// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"net/http"
	"time"

	"github.com/spf13/cobra"
)

// ContainCmd returns the "watchman contain" command tree for runtime containment.
func ContainCmd() *cobra.Command {
	var shared adminClientOpts
	cmd := &cobra.Command{
		Use:   "contain",
		Short: "Inspect, apply, or release runtime per-session and per-agent containment",
	}
	cmd.PersistentFlags().StringVarP(&shared.ConfigFile, "config", "c", "", "Watchman config file path")
	cmd.PersistentFlags().StringVar(&shared.APIURL, "api-url", "", "Authenticated admin API base URL")
	cmd.PersistentFlags().StringVar(&shared.TokenFile, "token-file", "", "Bearer token file authenticating admin requests")
	cmd.PersistentFlags().BoolVar(&shared.JSONOut, "json", false, "Emit JSON output")

	cmd.AddCommand(
		containListCmd(&shared),
		containApplyCmd(&shared),
		containReleaseCmd(&shared),
	)
	return cmd
}

func containListCmd(shared *adminClientOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List active runtime containments",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := resolveAdminClient(*shared)
			if err != nil {
				return err
			}
			raw, _, err := c.doJSON(cmd.Context(), http.MethodGet, "/api/v1/containment", nil)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
}

func containApplyCmd(shared *adminClientOpts) *cobra.Command {
	var (
		scope    string
		target   string
		tier     string
		duration time.Duration
		actor    string
		reason   string
	)
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Contain a session or agent at soft or hard tier",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := resolveAdminClient(*shared)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"scope":            scope,
				"target":           target,
				"tier":             tier,
				"duration_seconds": int(duration.Seconds()),
				"actor":            actor,
				"reason":           reason,
			}
			raw, _, err := c.doJSON(cmd.Context(), http.MethodPost, "/api/v1/containment/contain", payload)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "session", "Target scope: session or agent")
	cmd.Flags().StringVar(&target, "target", "", "Target session or agent identifier")
	cmd.Flags().StringVar(&tier, "tier", "soft", "Containment tier: soft or hard")
	cmd.Flags().DurationVar(&duration, "duration", 10*time.Minute, "Containment duration (e.g. 10m)")
	cmd.Flags().StringVar(&actor, "actor", "cli-operator", "Operator actor label")
	cmd.Flags().StringVar(&reason, "reason", "", "Containment reason")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func containReleaseCmd(shared *adminClientOpts) *cobra.Command {
	var (
		scope      string
		target     string
		sessionRef string
		actor      string
		reason     string
	)
	cmd := &cobra.Command{
		Use:   "release",
		Short: "Release manual containment on a session (by --session-ref or --target) or agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (target == "" && sessionRef == "") || (target != "" && sessionRef != "") {
				return fmt.Errorf("specify exactly one of --target or --session-ref")
			}
			if sessionRef != "" && scope != "" && scope != "session" {
				return fmt.Errorf("--session-ref is valid only with --scope session")
			}
			c, _, err := resolveAdminClient(*shared)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"scope":  scope,
				"actor":  actor,
				"reason": reason,
			}
			if sessionRef != "" {
				payload["session_ref"] = sessionRef
			} else {
				payload["target"] = target
			}
			raw, _, err := c.doJSON(cmd.Context(), http.MethodPost, "/api/v1/containment/release", payload)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "session", "Target scope: session or agent")
	cmd.Flags().StringVar(&target, "target", "", "Target session or agent identifier")
	cmd.Flags().StringVar(&sessionRef, "session-ref", "", "Opaque session_ref returned by contain list/apply")
	cmd.Flags().StringVar(&actor, "actor", "cli-operator", "Operator actor label")
	cmd.Flags().StringVar(&reason, "reason", "", "Release reason")
	return cmd
}
