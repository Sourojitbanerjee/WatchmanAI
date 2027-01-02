// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/signal"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/proxy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// WrapCmd returns "watchman wrap" to run any AI agent or CLI tool behind an
// ephemeral loopback Watchman proxy with sanitized environment and OS supervision.
func WrapCmd() *cobra.Command {
	var (
		configFile     string
		mode           string
		sandboxEnabled bool
		landlock       bool
		seccomp        bool
		workspace      string
		evidenceDir    string
		evidenceKey    string
		agentID        string
	)
	cmd := &cobra.Command{
		Use:   "wrap [flags] -- COMMAND [ARGS...]",
		Short: "Launch an AI agent through an ephemeral loopback Watchman proxy and process supervisor",
		Long: `Starts a temporary Watchman HTTP/CONNECT proxy on 127.0.0.1:0, exports
HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY (loopback-only NO_PROXY), runs COMMAND
under Watchman's supervised process runner, and tears down cleanly on exit.

Note: direct sockets opened by child processes ignore proxy env vars unless
paired with OS egress rules (e.g. firewall, NetworkPolicy, or sandbox flags).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash != 0 || len(args) == 0 {
				return errors.New("provide command and arguments after '--' (e.g. watchman wrap -- curl https://example.com)")
			}
			cfg, _, err := loadRuntimeConfig(configFile, false, "")
			if err != nil {
				return err
			}
			if mode != "" {
				cfg.Mode = mode
			}
			cfg.ForwardProxy.Enabled = true
			if sandboxEnabled {
				cfg.Sandbox.Enabled = true
			}
			if landlock {
				cfg.Sandbox.Landlock = true
			}
			if seccomp {
				cfg.Sandbox.Seccomp = true
			}
			if workspace != "" {
				cfg.Sandbox.Workspace = workspace
			}
			cfg.ApplyEvidenceOverrides(evidenceDir, evidenceKey, "")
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

			p, err := proxy.New(cfg, sc, al, proxy.WithEngine(eng))
			if err != nil {
				return err
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return err
			}
			srv := &http.Server{
				Handler:           p,
				ReadHeaderTimeout: 5 * time.Second,
			}
			go func() { _ = srv.Serve(ln) }()
			defer func() {
				shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = srv.Shutdown(shCtx)
			}()

			proxyURL := "http://" + ln.Addr().String()
			env := []string{
				"HTTP_PROXY=" + proxyURL,
				"HTTPS_PROXY=" + proxyURL,
				"ALL_PROXY=" + proxyURL,
				"http_proxy=" + proxyURL,
				"https_proxy=" + proxyURL,
				"all_proxy=" + proxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
				"no_proxy=localhost,127.0.0.1,::1",
			}
			if agentID != "" {
				env = append(env, "WATCHMAN_AGENT_ID="+agentID)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), shutdownSignals()...)
			defer stop()

			err = process.RunManaged(ctx, process.Spec{
				Command:      args[0],
				Args:         args[1:],
				Dir:          workspace,
				Env:          env,
				Stdin:        cmd.InOrStdin(),
				Stdout:       cmd.OutOrStdout(),
				Stderr:       cmd.ErrOrStderr(),
				Sandbox:      cfg.Sandbox,
				ConnRegistry: eng.ConnRegistry(),
				AgentID:      agentID,
			})
			if err != nil {
				return fmt.Errorf("wrapped command failed: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&mode, "mode", "", "Override posture mode (strict, balanced, audit, permissive)")
	cmd.Flags().BoolVar(&sandboxEnabled, "sandbox", false, "Enable OS sandbox validation")
	cmd.Flags().BoolVar(&landlock, "landlock", false, "Enable Linux Landlock kernel filesystem confinement")
	cmd.Flags().BoolVar(&seccomp, "seccomp", false, "Enable Linux seccomp-BPF syscall confinement")
	cmd.Flags().StringVar(&workspace, "workspace", "", "Working directory / sandbox workspace")
	cmd.Flags().StringVar(&evidenceDir, "evidence-dir", "", "Optional flight-recorder evidence directory")
	cmd.Flags().StringVar(&evidenceKey, "evidence-key", "", "Optional Ed25519 receipt-signing key file")
	cmd.Flags().StringVar(&agentID, "agent", "", "Optional agent identifier")
	return cmd
}
