// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// ExecCmd returns "watchman exec" for supervised child command execution.
func ExecCmd() *cobra.Command {
	var (
		configFile         string
		agentID            string
		sessionID          string
		sandboxEnabled     bool
		strict             bool
		workspace          string
		maxMemoryMB        int
		maxOpenFiles       int
		timeout            time.Duration
		graceTimeout       time.Duration
		evidenceDir        string
		evidenceKey        string
		evidenceFailPolicy string
	)
	cmd := &cobra.Command{
		Use:   "exec [flags] -- COMMAND [ARGS...]",
		Short: "Execute a command under Watchman enforcement, environment sanitization, and OS process supervision",
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash != 0 || len(args) == 0 {
				return errors.New("provide command and arguments after '--' (e.g. watchman exec -- echo ok)")
			}
			cfg, _, err := loadRuntimeConfig(configFile, false, "")
			if err != nil {
				return err
			}
			if sandboxEnabled {
				cfg.Sandbox.Enabled = true
			}
			if strict {
				cfg.Sandbox.Strict = true
			}
			if workspace != "" {
				cfg.Sandbox.Workspace = workspace
			}
			if maxMemoryMB > 0 {
				cfg.Sandbox.MaxMemoryMB = maxMemoryMB
			}
			if maxOpenFiles > 0 {
				cfg.Sandbox.MaxOpenFiles = maxOpenFiles
			}
			if graceTimeout > 0 {
				cfg.Sandbox.GracefulShutdownSeconds = max(1, int(graceTimeout.Seconds()))
			}
			cfg.ApplyEvidenceOverrides(evidenceDir, evidenceKey, evidenceFailPolicy)
			if err := cfg.Validate(); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			al, err := audit.New(audit.Options{Format: cfg.Logging.Format, Stream: cmd.ErrOrStderr(), IncludeBlocked: true, Level: cfg.Logging.Level})
			if err != nil {
				return err
			}
			defer al.Close()

			sc, err := scanner.New(cfg)
			if err != nil {
				return err
			}
			defer sc.Close()

			eng, err := enforce.New(cfg, enforce.Options{Audit: al, Scanner: sc})
			if err != nil {
				return err
			}
			defer func() { _ = eng.Close() }()

			execCtx := decision.WithActionContext(cmd.Context(), decision.ActionContext{
				SessionID: sessionID,
				AgentID:   agentID,
				Transport: "subprocess",
				Action:    "exec",
				Target:    args[0],
			})
			dec, err := eng.Apply(execCtx, decision.Allow("subprocess", "exec"))
			if err != nil || !dec.Allowed {
				_ = eng.RecordDecision(execCtx, decision.EvidenceInput{
					EventType: "subprocess_policy",
					Category:  string(receipt.CategoryProcessExec),
					Operation: "exec",
					Target:    args[0],
					Decision:  dec,
				})
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("subprocess blocked (%s): %s", dec.ReasonCode, dec.Summary))
			}
			if rErr := eng.RecordDecision(execCtx, decision.EvidenceInput{
				EventType: "subprocess_policy",
				Category:  string(receipt.CategoryProcessExec),
				Operation: "exec",
				Target:    args[0],
				Outcome:   string(receipt.OutcomeAllowed),
				Decision:  dec,
			}); rErr != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("subprocess aborted (%s): %w", blockreason.EvidenceFailure, rErr))
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), shutdownSignals()...)
			defer stop()
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}

			runErr := process.RunManaged(ctx, process.Spec{
				Command:      args[0],
				Args:         args[1:],
				Dir:          workspace,
				Stdin:        cmd.InOrStdin(),
				Stdout:       cmd.OutOrStdout(),
				Stderr:       cmd.ErrOrStderr(),
				GraceTimeout: graceTimeout,
				Sandbox:      cfg.Sandbox,
				ConnRegistry: eng.ConnRegistry(),
				SessionID:    sessionID,
				AgentID:      agentID,
			})
			postOutcome := receipt.OutcomeExecuted
			postDec := decision.Allow("subprocess", "exec")
			if runErr != nil {
				postOutcome = receipt.OutcomeExecutionFailed
				postDec.Summary = "subprocess exited with error: " + runErr.Error()
			}
			postErr := eng.RecordDecision(execCtx, decision.EvidenceInput{
				EventType: "subprocess_execution",
				Category:  string(receipt.CategoryProcessExec),
				Operation: "exec",
				Target:    args[0],
				Outcome:   string(postOutcome),
				Decision:  postDec,
			})
			if runErr != nil {
				return cliutil.ExitCodeError(cliutil.ExitSubprocess, runErr)
			}
			if postErr != nil {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("post-execution evidence persistence failed (%s): %w", blockreason.EvidenceFailure, postErr))
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&agentID, "agent", "", "Logical agent identity attached to subprocess enforcement")
	cmd.Flags().StringVar(&sessionID, "session", "", "Logical session identifier")
	cmd.Flags().BoolVar(&sandboxEnabled, "sandbox", false, "Enable OS sandbox controls where supported")
	cmd.Flags().BoolVar(&strict, "strict", false, "Fail closed if OS sandbox/resource limits cannot be applied")
	cmd.Flags().StringVar(&workspace, "workspace", "", "Validated workspace root for subprocess execution")
	cmd.Flags().IntVar(&maxMemoryMB, "max-memory-mb", 0, "Optional child memory ceiling in MiB")
	cmd.Flags().IntVar(&maxOpenFiles, "max-open-files", 0, "Optional open file descriptor limit override")
	cmd.Flags().DurationVar(&timeout, "timeout", 0, "Maximum child execution duration")
	cmd.Flags().DurationVar(&graceTimeout, "grace-timeout", 5*time.Second, "Graceful termination window before forced tree kill")
	cmd.Flags().StringVar(&evidenceDir, "evidence-dir", "", "Flight recorder evidence directory path")
	cmd.Flags().StringVar(&evidenceKey, "evidence-key", "", "Ed25519 signing private key path for security receipts")
	cmd.Flags().StringVar(&evidenceFailPolicy, "evidence-fail-policy", "", "Evidence persistence failure policy (warn or fail_closed)")
	return cmd
}

// SandboxCmd returns "watchman sandbox" for honest host capability probing and workspace checks.
func SandboxCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sandbox",
		Short: "Inspect host OS process isolation capabilities and validate workspace safety",
	}
	cmd.AddCommand(sandboxProbeCmd())
	return cmd
}

func sandboxProbeCmd() *cobra.Command {
	var (
		jsonOut   bool
		workspace string
	)
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Report honest OS process isolation capabilities on this host",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			caps := process.ProbeCapabilities()
			if workspace != "" {
				if err := process.ValidateWorkspace(workspace); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}
			if jsonOut {
				b, _ := json.MarshalIndent(caps, "", "  ")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", caps.Summary())
			for _, note := range caps.Notes {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  - %s\n", note)
			}
			if workspace != "" {
				abs, _ := os.Getwd()
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Workspace validation: OK (%s, cwd=%s)\n", workspace, abs)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON capability report")
	cmd.Flags().StringVar(&workspace, "workspace", "", "Optional workspace directory to validate")
	return cmd
}
