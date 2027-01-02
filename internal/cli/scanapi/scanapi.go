// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package scanapi implements the `watchman scan-api` CLI command.
package scanapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
	domscanapi "github.com/Sourojitbanerjee/WatchmanAI/internal/scanapi"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// Cmd returns the "watchman scan-api" command.
func Cmd() *cobra.Command {
	var (
		configFile  string
		listen      string
		tokenFile   string
		allowRemote bool
	)
	cmd := &cobra.Command{
		Use:   "scan-api",
		Short: "Serve Watchman's standalone evaluation-plane JSON scan API (POST /api/v1/scan)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if configFile == "" {
				if d, err := cliutil.DiscoverConfigPathStrict(); err == nil {
					configFile = d
				}
			}
			cfg, err := cliutil.LoadConfigOrDefault(configFile)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			token, err := remote.LoadBearerToken(tokenFile)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--token-file: %w", err))
			}
			if err := domscanapi.ValidateBind(listen, allowRemote, token); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			sc, err := scanner.New(cfg)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			defer sc.Close()
			handler, err := domscanapi.New(cfg, sc, token)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			srv := &http.Server{
				Addr:              listen,
				Handler:           handler,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       10 * time.Second,
				WriteTimeout:      15 * time.Second,
				IdleTimeout:       60 * time.Second,
				MaxHeaderBytes:    16 * 1024,
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			cmd.Printf("Watchman scan-api listening on http://%s (auth=%t)\n", ln.Addr().String(), token != "")
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() {
				<-ctx.Done()
				shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shCtx)
			}()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8890", "listen address (loopback by default)")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "bearer token file (required for non-loopback)")
	cmd.Flags().BoolVar(&allowRemote, "allow-remote", false, "allow non-loopback binding (requires --token-file)")
	return cmd
}
