// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package canary implements the `watchman canary` command to generate tripwire
// canary token configuration snippets.
package canary

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"github.com/spf13/cobra"
)

const (
	formatYAML = "yaml"
	formatJSON = "json"
)

type jsonCanaryTokens struct {
	Enabled bool              `json:"enabled"`
	Tokens  []jsonCanaryToken `json:"tokens"`
}

type jsonCanaryToken struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	EnvVar string `json:"env_var,omitempty"`
}

// Cmd constructs the "watchman canary" command.
func Cmd() *cobra.Command {
	var (
		format  string
		name    string
		value   string
		envVar  string
		literal bool
	)

	cmd := &cobra.Command{
		Use:   "canary",
		Short: "Generate a canary_tokens tripwire configuration snippet",
		Long: `Print a canary_tokens snippet ready for watchman.yaml.

By default, emits an environment variable placeholder (${VAR}) to avoid writing
secret tripwire values to stdout. Pass --literal only when intentionally exporting
the literal decoy secret.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != formatYAML && format != formatJSON {
				return fmt.Errorf("invalid format %q: must be yaml or json", format)
			}
			displayValue := "${" + envVar + "}"
			if envVar == "" && !literal {
				literal = true
			}
			if literal {
				if value == "" {
					value = defaultCanaryValue()
				}
				displayValue = value
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "warning: --literal prints the canary token value to stdout; avoid capturing in shared logs")
			}

			if format == formatJSON {
				payload := jsonCanaryTokens{
					Enabled: true,
					Tokens:  []jsonCanaryToken{{Name: name, Value: displayValue, EnvVar: envVar}},
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]jsonCanaryTokens{"canary_tokens": payload})
			}

			w := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(w, "canary_tokens:\n  enabled: true\n  tokens:\n    - name: %q\n      value: %q\n", name, displayValue); err != nil {
				return err
			}
			if envVar != "" {
				if _, err := fmt.Fprintf(w, "      env_var: %q\n", envVar); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", formatYAML, "output format: yaml or json")
	cmd.Flags().StringVar(&name, "name", "aws_canary", "canary token identifier")
	cmd.Flags().StringVar(&value, "value", "", "explicit decoy secret value (used with --literal)")
	cmd.Flags().StringVar(&envVar, "env-var", "AWS_CANARY_KEY", "environment variable holding the decoy token")
	cmd.Flags().BoolVar(&literal, "literal", false, "emit actual decoy token value instead of env var placeholder")

	return cmd
}

func defaultCanaryValue() string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	b.WriteString("AKIA")
	for range 16 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			b.WriteByte('X')
			continue
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String()
}
