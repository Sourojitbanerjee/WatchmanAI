// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
)

type sinkView struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Endpoint       string `json:"endpoint"`
	AuthMode       string `json:"auth_mode"`
	RequireAck     bool   `json:"require_ack"`
	DeliveryPolicy string `json:"delivery_policy"`
}

type sinksReport struct {
	Enabled        bool       `json:"enabled"`
	DeliveryPolicy string     `json:"delivery_policy,omitempty"`
	QueueDir       string     `json:"queue_dir,omitempty"`
	MaxAttempts    int        `json:"max_attempts,omitempty"`
	Sinks          []sinkView `json:"sinks"`
}

type deliveryStatusReport struct {
	Enabled  bool                `json:"enabled"`
	QueueDir string              `json:"queue_dir,omitempty"`
	Policy   string              `json:"policy,omitempty"`
	Sinks    []remote.QueueStats `json:"sinks"`
}

func sinksCmd() *cobra.Command {
	var configFile string
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "sinks",
		Short: "List configured remote evidence sinks (offline, no network)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigForRemote(configFile)
			if err != nil {
				return err
			}
			rc := cfg.Evidence.Remote
			report := sinksReport{
				Enabled:        rc.Enabled,
				DeliveryPolicy: rc.DeliveryPolicy,
				QueueDir:       rc.QueueDir,
				MaxAttempts:    rc.MaxAttempts,
				Sinks:          []sinkView{},
			}
			for _, s := range rc.Sinks {
				report.Sinks = append(report.Sinks, sinkView{
					Name:           s.Name,
					Type:           s.Type,
					Endpoint:       remote.MaskEndpointURL(s.URL),
					AuthMode:       authModeOf(s),
					RequireAck:     requireAckOf(s),
					DeliveryPolicy: rc.DeliveryPolicy,
				})
			}
			if jsonOut {
				return printIndentedJSON(cmd.OutOrStdout(), report)
			}
			if !report.Enabled {
				cmd.Println("Remote evidence delivery: disabled")
			} else {
				cmd.Printf("Remote evidence delivery: enabled | policy=%s queue=%s max_attempts=%d\n",
					report.DeliveryPolicy, report.QueueDir, report.MaxAttempts)
			}
			if len(report.Sinks) == 0 {
				cmd.Println("No remote sinks configured.")
				return nil
			}
			for _, s := range report.Sinks {
				cmd.Printf("- %s type=%s endpoint=%s auth=%s require_ack=%v\n",
					s.Name, s.Type, s.Endpoint, s.AuthMode, s.RequireAck)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON report")
	return cmd
}

func deliveryStatusCmd() *cobra.Command {
	var configFile string
	var jsonOut bool
	var sinkFilter string
	cmd := &cobra.Command{
		Use:   "delivery-status",
		Short: "Report persistent remote evidence delivery queue state (offline)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigForRemote(configFile)
			if err != nil {
				return err
			}
			rc := cfg.Evidence.Remote
			report := deliveryStatusReport{
				Enabled:  rc.Enabled,
				QueueDir: rc.QueueDir,
				Policy:   rc.DeliveryPolicy,
				Sinks:    []remote.QueueStats{},
			}
			filter := strings.TrimSpace(sinkFilter)
			if rc.Enabled {
				for _, s := range rc.Sinks {
					if filter != "" && s.Name != filter {
						continue
					}
					stats, serr := remote.PeekQueue(rc.QueueDir, s.Name, rc.MaxQueueDepth)
					if serr != nil {
						return cliutil.ExitCodeError(cliutil.ExitGeneral, serr)
					}
					report.Sinks = append(report.Sinks, stats)
				}
			}
			if jsonOut {
				return printIndentedJSON(cmd.OutOrStdout(), report)
			}
			if !report.Enabled {
				cmd.Println("Remote evidence delivery: disabled")
				return nil
			}
			cmd.Printf("Remote evidence delivery: policy=%s queue=%s\n", report.Policy, report.QueueDir)
			if len(report.Sinks) == 0 {
				cmd.Println("No matching sinks configured.")
				return nil
			}
			for _, s := range report.Sinks {
				cmd.Printf("- %s pending=%d delivered=%d failed=%d max_depth=%d\n",
					s.SinkID, s.Pending, s.Delivered, s.Failed, s.MaxDepth)
				if s.OldestPending != "" {
					cmd.Printf("  oldest pending: %s\n", s.OldestPending)
				}
				if s.LastError != "" {
					cmd.Printf("  last error (%s): %s\n", s.LastErrorAt, s.LastError)
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&sinkFilter, "sink", "", "Only report this sink name")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON report")
	return cmd
}

func loadConfigForRemote(configFile string) (*config.Config, error) {
	if configFile == "" {
		if disc, err := cliutil.DiscoverConfigPathStrict(); err == nil && disc != "" {
			configFile = disc
		}
	}
	cfg, err := cliutil.LoadConfigOrDefault(configFile)
	if err != nil {
		return nil, cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	return cfg, nil
}

func authModeOf(s config.RemoteSinkConfig) string {
	switch {
	case strings.TrimSpace(s.AWSCredentialsFile) != "":
		return "aws_sigv4"
	case strings.TrimSpace(s.TokenFile) != "":
		return "bearer"
	default:
		return "none"
	}
}

func requireAckOf(s config.RemoteSinkConfig) bool {
	if s.RequireAck != nil {
		return *s.RequireAck
	}
	return s.Type == config.RemoteSinkHTTPS
}
