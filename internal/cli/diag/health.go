// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/secperm"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// Health check status values.
const (
	healthOK    = "ok"
	healthWarn  = "warn"
	healthFail  = "fail"
	healthSkip  = "skipped"
	healthProbe = ".watchman-health-probe"
)

type healthCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type healthReport struct {
	Status string        `json:"status"`
	Live   bool          `json:"live"`
	Ready  bool          `json:"ready"`
	Checks []healthCheck `json:"checks"`
}

// HealthCmd returns the "watchman health" probe command used by container and
// Kubernetes probes. It performs read-only checks plus a single short-lived
// write probe; it never opens the flight recorder and never prints secrets.
func HealthCmd() *cobra.Command {
	var configFile string
	var jsonOut bool
	var liveness bool

	cmd := &cobra.Command{
		Use:   "health",
		Short: "Offline liveness and readiness probe for container deployments",
		Long: `Reports whether the process is live and whether the configured protected
operations can safely proceed. Readiness checks configuration validity, evidence
storage writability, signing-key availability, and fail-closed remote delivery
state. It does not open the flight recorder and does not contact remote sinks.

Exit codes: 0 ready/live, 1 not ready, 2 configuration invalid.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadHealthConfig(configFile, liveness)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			report := healthReport{Status: "alive", Live: true, Ready: true, Checks: []healthCheck{}}
			if !liveness {
				report.Checks = readinessChecks(cfg)
				for _, c := range report.Checks {
					if c.Status == healthFail {
						report.Ready = false
					}
				}
				if report.Ready {
					report.Status = "ready"
				} else {
					report.Status = "not_ready"
				}
			}

			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				if err := enc.Encode(report); err != nil {
					return err
				}
			} else if liveness {
				cmd.Println("live")
			} else {
				cmd.Printf("status: %s\n", report.Status)
				for _, c := range report.Checks {
					line := fmt.Sprintf("- %s: %s", c.Name, c.Status)
					if c.Detail != "" {
						line += " (" + c.Detail + ")"
					}
					cmd.Println(line)
				}
			}
			if !report.Ready {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf("watchman is not ready"))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON report")
	cmd.Flags().BoolVar(&liveness, "liveness", false, "Check process liveness only")
	return cmd
}

// loadHealthConfig loads and validates configuration. Liveness must not depend on
// secret files: a rotated or briefly unavailable token would otherwise restart a
// healthy process. Readiness resolves runtime credentials.
func loadHealthConfig(configFile string, liveness bool) (*config.Config, error) {
	if configFile == "" {
		if disc, err := cliutil.DiscoverConfigPathStrict(); err == nil && disc != "" {
			configFile = disc
		}
	}
	if configFile == "" {
		cfg := config.Defaults()
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	var cfg *config.Config
	var err error
	if liveness {
		cfg, err = config.Load(configFile)
	} else {
		cfg, err = config.LoadForRuntime(configFile)
	}
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func readinessChecks(cfg *config.Config) []healthCheck {
	checks := []healthCheck{{Name: "config", Status: healthOK, Detail: "configuration validated"}}

	eff := cfg.EffectiveEvidence()
	switch {
	case !eff.Enabled:
		checks = append(checks, healthCheck{Name: "evidence_storage", Status: healthSkip, Detail: "evidence recording disabled"})
	case strings.TrimSpace(eff.StoragePath) == "":
		checks = append(checks, healthCheck{Name: "evidence_storage", Status: healthFail, Detail: "evidence storage path is not configured"})
	default:
		checks = append(checks, checkEvidenceStorage(eff.StoragePath))
	}

	if eff.Enabled && strings.TrimSpace(eff.SigningKeyPath) != "" {
		if _, err := signing.LoadPrivateKeyFileForPurposeStrict(eff.SigningKeyPath, signing.PurposeReceiptSigning); err != nil {
			checks = append(checks, healthCheck{Name: "signing_key", Status: healthFail, Detail: "signing key is not usable"})
		} else {
			checks = append(checks, healthCheck{Name: "signing_key", Status: healthOK, Detail: "signing key loaded"})
		}
	} else {
		checks = append(checks, healthCheck{Name: "signing_key", Status: healthSkip, Detail: "no signing key configured"})
	}

	checks = append(checks, checkRemoteDelivery(cfg))

	if strings.TrimSpace(cfg.MetricsListen) != "" {
		checks = append(checks, healthCheck{Name: "telemetry", Status: healthWarn, Detail: "metrics listener configured; verify authentication from the scrape side"})
	} else {
		checks = append(checks, healthCheck{Name: "telemetry", Status: healthSkip, Detail: "metrics listener disabled"})
	}
	return checks
}

func checkEvidenceStorage(dir string) healthCheck {
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	if err != nil {
		return healthCheck{Name: "evidence_storage", Status: healthFail, Detail: "evidence storage directory is missing"}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return healthCheck{Name: "evidence_storage", Status: healthFail, Detail: "evidence storage path is not a real directory"}
	}
	if runtime.GOOS != "windows" && secperm.TooPermissive(info.Mode().Perm(), 0o077) {
		return healthCheck{Name: "evidence_storage", Status: healthFail, Detail: "evidence storage permissions are too open (want 0700)"}
	}
	probe := filepath.Join(clean, healthProbe+"-"+fmt.Sprintf("%d", time.Now().UnixNano()))
	f, err := os.OpenFile(probe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return healthCheck{Name: "evidence_storage", Status: healthFail, Detail: "evidence storage is not writable"}
	}
	_, werr := f.Write([]byte("probe\n"))
	cerr := f.Close()
	_ = os.Remove(probe)
	if werr != nil || cerr != nil {
		return healthCheck{Name: "evidence_storage", Status: healthFail, Detail: "evidence storage write probe failed"}
	}
	return healthCheck{Name: "evidence_storage", Status: healthOK, Detail: "evidence storage is writable"}
}

func checkRemoteDelivery(cfg *config.Config) healthCheck {
	rc := cfg.Evidence.Remote
	if !rc.Enabled {
		return healthCheck{Name: "remote_delivery", Status: healthSkip, Detail: "remote evidence delivery disabled"}
	}
	eff := cfg.EffectiveEvidence()
	failClosed := eff.FailPolicy == config.EvidenceFailClosed
	var pending int
	for _, sink := range rc.Sinks {
		stats, err := remote.PeekQueue(rc.QueueDir, sink.Name, rc.MaxQueueDepth)
		if err != nil {
			if failClosed {
				return healthCheck{Name: "remote_delivery", Status: healthFail, Detail: "remote delivery queue is unreadable under fail_closed"}
			}
			continue
		}
		pending += stats.Pending
	}
	if failClosed && rc.MaxQueueDepth > 0 && pending >= rc.MaxQueueDepth {
		return healthCheck{Name: "remote_delivery", Status: healthFail, Detail: "remote delivery queue is full under fail_closed"}
	}
	if failClosed {
		return healthCheck{Name: "remote_delivery", Status: healthOK, Detail: "fail_closed delivery queue has capacity"}
	}
	return healthCheck{Name: "remote_delivery", Status: healthOK, Detail: "best_effort delivery configured"}
}
