// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package process

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
)

const defaultGraceTimeout = 5 * time.Second

// Spec configures a supervised child subprocess launch.
type Spec struct {
	Command      string
	Args         []string
	Dir          string
	Env          []string
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
	UsePipes     bool // expose StdinPipe / StdoutPipe / StderrPipe directly
	GraceTimeout time.Duration
	Sandbox      config.Sandbox
	ConnRegistry *killswitch.ConnRegistry
	SessionID    string
	AgentID      string
}

// ManagedProcess wraps a supervised OS subprocess and guarantees graceful-to-forced
// termination, process-tree cleanup, and deadlock-free Wait semantics.
type ManagedProcess struct {
	cmd          *exec.Cmd
	pid          int
	grace        time.Duration
	killTree     bool
	connReg      *killswitch.ConnRegistry
	connRegID    uint64
	isolation    []string
	caps         Capabilities
	cleanup      func()
	cancel       context.CancelFunc
	stopWatch    func() bool
	waitOnce     sync.Once
	waitErr      error
	stdinPipe    io.WriteCloser
	stdoutPipe   io.ReadCloser
	stderrPipe   io.ReadCloser
	platformData any
}

// PID returns the OS process ID of the launched child (0 if exited or unavailable).
func (p *ManagedProcess) PID() int {
	if p == nil {
		return 0
	}
	return p.pid
}

// AppliedIsolation returns labels describing isolation and limits applied at launch.
func (p *ManagedProcess) AppliedIsolation() []string {
	if p == nil {
		return nil
	}
	return append([]string(nil), p.isolation...)
}

// Capabilities returns host platform isolation capabilities probed at launch.
func (p *ManagedProcess) Capabilities() Capabilities {
	if p == nil {
		return ProbeCapabilities()
	}
	return p.caps
}

// StdinPipe returns the child's stdin write closer when Spec.UsePipes is true.
func (p *ManagedProcess) StdinPipe() io.WriteCloser { return p.stdinPipe }

// StdoutPipe returns the child's stdout read closer when Spec.UsePipes is true.
func (p *ManagedProcess) StdoutPipe() io.ReadCloser { return p.stdoutPipe }

// StderrPipe returns the child's stderr read closer when Spec.UsePipes is true.
func (p *ManagedProcess) StderrPipe() io.ReadCloser { return p.stderrPipe }

// Start spawns a supervised child process with platform process-group / JobObject
// binding, sanitized environment, optional Seatbelt/rlimit isolation, and context
// cancellation propagation.
func Start(ctx context.Context, spec Spec) (*ManagedProcess, error) {
	if strings.TrimSpace(spec.Command) == "" {
		return nil, errors.New("process: command must not be empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	caps := ProbeCapabilities()
	grace := spec.GraceTimeout
	if grace <= 0 {
		if spec.Sandbox.GracefulShutdownSeconds > 0 {
			grace = time.Duration(spec.Sandbox.GracefulShutdownSeconds) * time.Second
		} else {
			grace = defaultGraceTimeout
		}
	}
	killTree := spec.Sandbox.KillProcessTree == nil || *spec.Sandbox.KillProcessTree
	cleanEnv := spec.Sandbox.CleanEnv == nil || *spec.Sandbox.CleanEnv

	workspace := strings.TrimSpace(spec.Sandbox.Workspace)
	if workspace == "" {
		workspace = strings.TrimSpace(spec.Dir)
	}
	if spec.Sandbox.Enabled {
		if err := ValidateWorkspace(workspace); err != nil {
			return nil, fmt.Errorf("process sandbox workspace: %w", err)
		}
	}

	resolvedCmd := spec.Command
	if !strings.ContainsAny(resolvedCmd, `/\`) {
		if lp, err := exec.LookPath(resolvedCmd); err == nil {
			resolvedCmd = lp
		}
	} else {
		resolvedCmd = filepath.Clean(resolvedCmd)
	}

	subCtx, cancel := context.WithCancel(ctx)
	// Do not rely solely on exec.CommandContext's immediate SIGKILL: we manage
	// graceful SIGTERM -> grace -> process-group SIGKILL teardown explicitly.
	cmd := exec.Command(resolvedCmd, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	} else if workspace != "" {
		cmd.Dir = workspace
	}
	applied := make([]string, 0, 8)
	if cleanEnv {
		cmd.Env = SanitizeEnv(os.Environ(), spec.Env)
		applied = append(applied, "clean_env")
	} else if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}

	preLabels, preData, cleanupFn, err := preparePlatformCommand(cmd, workspace, spec.Sandbox, caps)
	if err != nil {
		cancel()
		return nil, err
	}
	applied = append(applied, preLabels...)

	if pgLabel := configureProcessAttrs(cmd, spec.Sandbox, killTree); pgLabel != "" {
		applied = append(applied, pgLabel)
	}

	mp := &ManagedProcess{
		cmd:          cmd,
		grace:        grace,
		killTree:     killTree,
		connReg:      spec.ConnRegistry,
		isolation:    applied,
		caps:         caps,
		cleanup:      cleanupFn,
		cancel:       cancel,
		platformData: preData,
	}

	if spec.UsePipes {
		var pErr error
		if mp.stdinPipe, pErr = cmd.StdinPipe(); pErr != nil {
			mp.cleanupAll()
			return nil, fmt.Errorf("open child stdin pipe: %w", pErr)
		}
		if mp.stdoutPipe, pErr = cmd.StdoutPipe(); pErr != nil {
			mp.cleanupAll()
			return nil, fmt.Errorf("open child stdout pipe: %w", pErr)
		}
		if mp.stderrPipe, pErr = cmd.StderrPipe(); pErr != nil {
			mp.cleanupAll()
			return nil, fmt.Errorf("open child stderr pipe: %w", pErr)
		}
	} else {
		cmd.Stdin = spec.Stdin
		cmd.Stdout = spec.Stdout
		cmd.Stderr = spec.Stderr
	}

	if err := cmd.Start(); err != nil {
		mp.cleanupAll()
		return nil, fmt.Errorf("start %q: %w", spec.Command, err)
	}
	if cmd.Process != nil {
		mp.pid = cmd.Process.Pid
	}

	postIso, pdata, pErr := applyPostStartPlatformLimits(cmd, spec.Sandbox, caps, preData)
	if preData != nil && pdata != preData {
		cleanupPlatformHandle(preData)
	}
	mp.platformData = pdata
	if len(postIso) > 0 {
		mp.isolation = append(mp.isolation, postIso...)
	}
	if pErr != nil {
		if spec.Sandbox.Strict || (spec.Sandbox.Enabled && !spec.Sandbox.BestEffort) {
			_ = mp.forceStop()
			_ = mp.Wait()
			return nil, pErr
		}
	}

	if spec.ConnRegistry != nil {
		mp.connRegID = spec.ConnRegistry.Register(spec.SessionID, spec.AgentID, func() {
			_ = mp.Stop(context.Background())
		})
	}

	mp.stopWatch = context.AfterFunc(subCtx, func() {
		_ = mp.stopInternal(mp.grace)
	})

	return mp, nil
}

// Wait waits for the subprocess to finish and releases all platform/temp resources.
// Wait is safe to call from multiple goroutines concurrently.
func (p *ManagedProcess) Wait() error {
	if p == nil {
		return nil
	}
	p.waitOnce.Do(func() {
		p.waitErr = p.cmd.Wait()
		if p.stopWatch != nil {
			p.stopWatch()
		}
		if p.connReg != nil && p.connRegID != 0 {
			p.connReg.Unregister(p.connRegID)
		}
		p.cancel()
		p.cleanupAll()
	})
	return p.waitErr
}

// Stop initiates graceful shutdown and escalates to forced process-tree termination
// if the child does not exit before either ctx or GraceTimeout expires.
func (p *ManagedProcess) Stop(ctx context.Context) error {
	if p == nil || p.cmd == nil {
		return nil
	}
	grace := p.grace
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < grace {
				grace = rem
			}
		}
	}
	err := p.stopInternal(grace)
	werr := p.Wait()
	if err != nil {
		return err
	}
	return werr
}

func (p *ManagedProcess) stopInternal(grace time.Duration) error {
	if p.cmd.Process == nil {
		return nil
	}
	pid := p.pid
	if grace <= 0 {
		return killPlatformTree(p.cmd, pid, p.killTree, p.platformData)
	}
	_ = signalPlatformGraceful(p.cmd, pid, p.killTree)

	done := make(chan struct{})
	go func() {
		_ = p.Wait()
		close(done)
	}()

	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return killPlatformTree(p.cmd, pid, p.killTree, p.platformData)
	}
}

func (p *ManagedProcess) forceStop() error {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	return killPlatformTree(p.cmd, p.pid, p.killTree, p.platformData)
}

func (p *ManagedProcess) cleanupAll() {
	if p.stdinPipe != nil {
		_ = p.stdinPipe.Close()
	}
	if p.stdoutPipe != nil {
		_ = p.stdoutPipe.Close()
	}
	if p.stderrPipe != nil {
		_ = p.stderrPipe.Close()
	}
	cleanupPlatformHandle(p.platformData)
	if p.cleanup != nil {
		p.cleanup()
	}
	if p.cancel != nil {
		p.cancel()
	}
}

// RunManaged starts and waits for spec, enforcing cancellation and cleanup.
func RunManaged(ctx context.Context, spec Spec) error {
	mp, err := Start(ctx, spec)
	if err != nil {
		return err
	}
	return mp.Wait()
}
