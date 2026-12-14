// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

type approveOpts struct {
	adminClientOpts
	StateFile string
}

// ApproveCmd returns the "watchman approve" command tree for managing single-use
// REQUIRE_APPROVAL decisions either via authenticated admin API or secure 0600 state file.
func ApproveCmd() *cobra.Command {
	var shared approveOpts
	cmd := &cobra.Command{
		Use:   "approve",
		Short: "Inspect, grant, or deny single-use REQUIRE_APPROVAL requests",
	}
	cmd.PersistentFlags().StringVarP(&shared.ConfigFile, "config", "c", "", "Watchman config file path")
	cmd.PersistentFlags().StringVar(&shared.APIURL, "api-url", "", "Authenticated admin API base URL (optional when using --state-file)")
	cmd.PersistentFlags().StringVar(&shared.TokenFile, "token-file", "", "Bearer token file authenticating --api-url")
	cmd.PersistentFlags().StringVar(&shared.StateFile, "state-file", "", "Local 0600 approval state JSON file (default: approvals.state_file or ~/.watchman/approvals.json)")
	cmd.PersistentFlags().BoolVar(&shared.JSONOut, "json", false, "Emit JSON output")

	cmd.AddCommand(
		approveListCmd(&shared),
		approveResolveCmd(&shared, true),
		approveResolveCmd(&shared, false),
	)
	return cmd
}

func resolveApprovalManager(opts approveOpts) (*approval.Manager, *config.Config, error) {
	var cfg *config.Config
	var err error
	if opts.ConfigFile != "" {
		cfg, err = config.LoadForRuntime(opts.ConfigFile)
		if err != nil {
			return nil, nil, cliutil.ExitCodeError(cliutil.ExitConfig, err)
		}
	} else {
		cfg = config.Defaults()
	}
	apCfg := cfg.Approvals
	if strings.TrimSpace(opts.StateFile) != "" {
		apCfg.StateFile = opts.StateFile
	} else if apCfg.StateFile == "" {
		home, herr := cliutil.ResolveHomeDir()
		if herr != nil {
			return nil, cfg, herr
		}
		apCfg.StateFile = filepath.Join(home, "approvals.json")
	}
	mgr, err := approval.New(apCfg, approval.Options{})
	return mgr, cfg, err
}

func approveListCmd(shared *approveOpts) *cobra.Command {
	var statusFilter string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List pending or historical approval requests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if shared.APIURL != "" {
				c, _, err := resolveAdminClient(shared.adminClientOpts)
				if err != nil {
					return err
				}
				path := "/api/v1/approvals"
				if statusFilter != "" {
					path += "?status=" + url.QueryEscape(statusFilter)
				}
				raw, _, err := c.doJSON(cmd.Context(), http.MethodGet, path, nil)
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return nil
			}
			mgr, _, err := resolveApprovalManager(*shared)
			if err != nil {
				return err
			}
			recs := mgr.List(statusFilter)
			if shared.JSONOut {
				b, _ := json.MarshalIndent(map[string]any{"approvals": recs}, "", "  ")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			if len(recs) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No matching approval requests.")
				return nil
			}
			for _, r := range recs {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\tstatus=%s\ttransport=%s\taction=%s\ttarget=%s\texpires=%s\n",
					r.ID, r.Status, r.Binding.Transport, r.Binding.Action, r.Binding.Target, r.ExpiresAt.Format("2006-01-02T15:04:05Z"))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&statusFilter, "status", "", "Optional status filter: pending, approved, consumed, denied, expired")
	return cmd
}

func approveResolveCmd(shared *approveOpts, grant bool) *cobra.Command {
	var (
		approver string
		reason   string
	)
	use := "grant ID"
	short := "Approve a single-use REQUIRE_APPROVAL request by ID"
	actionVerb := "approve"
	if !grant {
		use = "deny ID"
		short = "Deny a REQUIRE_APPROVAL request by ID"
		actionVerb = "deny"
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(args[0])
			if shared.APIURL != "" {
				c, _, err := resolveAdminClient(shared.adminClientOpts)
				if err != nil {
					return err
				}
				raw, _, err := c.doJSON(cmd.Context(), http.MethodPost, "/api/v1/approvals/"+url.PathEscape(id)+"/"+actionVerb, map[string]any{
					"approver": approver,
					"reason":   reason,
				})
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return nil
			}
			mgr, _, err := resolveApprovalManager(*shared)
			if err != nil {
				return err
			}
			var rec approval.Record
			if grant {
				rec, err = mgr.Grant(id, approver, reason)
			} else {
				rec, err = mgr.Deny(id, approver, reason)
			}
			if err != nil {
				return err
			}
			rec.ConfirmCode = ""
			b, _ := json.MarshalIndent(rec, "", "  ")
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
			return nil
		},
	}
	cmd.Flags().StringVar(&approver, "approver", "cli-operator", "Approving/denying operator identity")
	cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded alongside decision")
	return cmd
}
