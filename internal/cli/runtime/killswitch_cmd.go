// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"
)

// KillSwitchCmd returns the "watchman killswitch" command tree.
func KillSwitchCmd() *cobra.Command {
	var shared adminClientOpts
	cmd := &cobra.Command{
		Use:   "killswitch",
		Short: "Control Watchman's emergency global, agent, and session kill switches",
	}
	cmd.PersistentFlags().StringVarP(&shared.ConfigFile, "config", "c", "", "Watchman config file path")
	cmd.PersistentFlags().StringVar(&shared.APIURL, "api-url", "", "Authenticated admin API base URL")
	cmd.PersistentFlags().StringVar(&shared.TokenFile, "token-file", "", "Bearer token file authenticating admin requests")
	cmd.PersistentFlags().BoolVar(&shared.JSONOut, "json", false, "Emit JSON output")

	cmd.AddCommand(
		killSwitchStatusCmd(&shared),
		killSwitchToggleCmd(&shared, true),
		killSwitchToggleCmd(&shared, false),
	)
	return cmd
}

func killSwitchStatusCmd(shared *adminClientOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Query current kill-switch state across all sources and scopes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := resolveAdminClient(*shared)
			if err != nil {
				return err
			}
			raw, _, err := c.doJSON(cmd.Context(), http.MethodGet, "/api/v1/killswitch/status", nil)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
}

func killSwitchToggleCmd(shared *adminClientOpts, activate bool) *cobra.Command {
	var (
		scope  string
		target string
		actor  string
		reason string
	)
	use := "activate"
	short := "Activate emergency kill switch (global, agent, or session)"
	if !activate {
		use = "deactivate"
		short = "Deactivate an API/scoped kill switch"
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := resolveAdminClient(*shared)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"active": activate,
				"scope":  scope,
				"target": target,
				"actor":  actor,
				"reason": reason,
			}
			raw, _, err := c.doJSON(cmd.Context(), http.MethodPost, "/api/v1/killswitch", payload)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "global", "Kill-switch scope: global, agent, or session")
	cmd.Flags().StringVar(&target, "target", "", "Agent ID or session ID when scope is agent/session")
	cmd.Flags().StringVar(&actor, "actor", "cli-operator", "Operator identity recorded in audit logs")
	cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded in audit logs")
	return cmd
}
