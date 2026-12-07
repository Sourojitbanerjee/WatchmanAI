// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/certgen"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

// TLSCmd returns the "watchman tls" command tree for MITM interception CA management.
func TLSCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tls",
		Short: "Manage local Watchman TLS CA certificates for CONNECT interception",
	}
	cmd.AddCommand(tlsInitCmd(), tlsShowCACmd())
	return cmd
}

func tlsInitCmd() *cobra.Command {
	var (
		org      string
		validity string
		outDir   string
		force    bool
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate an ephemeral ECDSA P-256 CA certificate and private key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dur, err := time.ParseDuration(validity)
			if err != nil {
				return fmt.Errorf("invalid --validity duration: %w", err)
			}
			if outDir == "" {
				outDir, err = cliutil.ResolveHomeDir()
				if err != nil {
					return fmt.Errorf("resolve Watchman home dir: %w", err)
				}
			}
			certPath := filepath.Join(outDir, "ca.pem")
			keyPath := filepath.Join(outDir, "ca-key.pem")
			ca, key, _, err := certgen.GenerateCA(org, dur)
			if err != nil {
				return err
			}
			if err := certgen.SaveCA(certPath, keyPath, ca, key, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "CA certificate: %s\nCA private key: %s\n", certPath, keyPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&org, "org", "Watchman", "Organization name for CA subject")
	cmd.Flags().StringVar(&validity, "validity", "8760h", "CA certificate validity duration")
	cmd.Flags().StringVar(&outDir, "out", "", "Output directory (default: ~/.watchman)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing CA files")
	return cmd
}

func tlsShowCACmd() *cobra.Command {
	var certPath string
	cmd := &cobra.Command{
		Use:   "show-ca",
		Short: "Print the public Watchman CA certificate PEM",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if certPath == "" {
				home, err := cliutil.ResolveHomeDir()
				if err != nil {
					return err
				}
				certPath = filepath.Join(home, "ca.pem")
			}
			raw, err := os.ReadFile(filepath.Clean(certPath))
			if err != nil {
				return fmt.Errorf("read CA cert %s: %w", certPath, err)
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
	cmd.Flags().StringVar(&certPath, "cert", "", "Path to CA certificate PEM")
	return cmd
}
