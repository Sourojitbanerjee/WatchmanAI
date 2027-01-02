// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package doctor implements `watchman doctor`, reporting configured-vs-enforceable
// security posture checks across policy, listeners, keys, evidence, and OS isolation.
package doctor

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/secperm"
)

// Check records one diagnostic probe result.
type Check struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "pass" | "warn" | "fail"
	Summary string `json:"summary"`
	Fix     string `json:"fix,omitempty"`
}

// Report summarizes all doctor diagnostics and platform capabilities.
type Report struct {
	ConfigFile   string               `json:"config_file"`
	PolicyHash   string               `json:"policy_hash,omitempty"`
	Pass         int                  `json:"pass"`
	Warn         int                  `json:"warn"`
	Fail         int                  `json:"fail"`
	Capabilities process.Capabilities `json:"capabilities"`
	Checks       []Check              `json:"checks"`
}

// Cmd constructs the "watchman doctor" command.
func Cmd() *cobra.Command {
	var (
		configFile string
		jsonOut    bool
		strict     bool
	)
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Audit configured vs enforceable Watchman security posture offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rep := Run(configFile)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				_ = enc.Encode(rep)
			} else {
				cmd.Printf("Watchman Doctor (%s)\n", rep.ConfigFile)
				if rep.PolicyHash != "" {
					cmd.Printf("Policy hash: %s\n", rep.PolicyHash)
				}
				cmd.Printf("Platform:    %s\n\n", rep.Capabilities.Summary())
				for _, c := range rep.Checks {
					cmd.Printf("  [%-4s] %-28s %s\n", strings.ToUpper(c.Status), c.Name, c.Summary)
					if c.Fix != "" && c.Status != "pass" {
						cmd.Printf("         fix: %s\n", c.Fix)
					}
				}
				cmd.Printf("\nSummary: %d pass, %d warn, %d fail\n", rep.Pass, rep.Warn, rep.Fail)
			}
			if rep.Fail > 0 || (strict && rep.Warn > 0) {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errors.New("doctor reported security or configuration issues"))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit JSON diagnostic report")
	cmd.Flags().BoolVar(&strict, "strict", false, "exit non-zero on warnings as well as failures")
	return cmd
}

// Run executes all offline configured-vs-enforceable posture checks.
func Run(configFile string) Report {
	caps := process.ProbeCapabilities()
	rep := Report{
		ConfigFile:   configFile,
		Capabilities: caps,
	}
	add := func(c Check) {
		switch c.Status {
		case "pass":
			rep.Pass++
		case "warn":
			rep.Warn++
		case "fail":
			rep.Fail++
		}
		rep.Checks = append(rep.Checks, c)
	}

	var cfg *config.Config
	if strings.TrimSpace(configFile) == "" {
		if detected := cliutil.DiscoverConfigPath(); detected != "" {
			if _, err := os.Stat(detected); err == nil {
				configFile = detected
			}
		}
	}
	if strings.TrimSpace(configFile) == "" {
		rep.ConfigFile = "(built-in defaults)"
		cfg = config.Defaults()
		add(Check{Name: "config", Status: "warn", Summary: "no config file specified; evaluating built-in defaults", Fix: "watchman generate config --preset balanced -o watchman.yaml"})
	} else {
		rep.ConfigFile = configFile
		loaded, err := config.Load(configFile)
		if err != nil {
			add(Check{Name: "config", Status: "fail", Summary: err.Error(), Fix: "run `watchman check --config " + configFile + "`"})
			return rep
		}
		cfg = loaded
		add(Check{Name: "config", Status: "pass", Summary: "loaded and validated cleanly"})
	}
	rep.PolicyHash = cfg.CanonicalPolicyHash()

	if cfg.EnforceEnabled() {
		add(Check{Name: "enforcement_mode", Status: "pass", Summary: "enforce=true (mode=" + cfg.Mode + ")"})
	} else {
		add(Check{Name: "enforcement_mode", Status: "warn", Summary: "enforce=false; ordinary findings warn instead of blocking (safety floor stays active)", Fix: "set enforce: true for production"})
	}

	checkListenerBind(add, "fetch_proxy.listen", cfg.FetchProxy.Listen)
	if cfg.ForwardProxy.Enabled {
		checkListenerBind(add, "forward_proxy.listen", cfg.ForwardProxy.Listen)
		if len(cfg.ForwardProxy.ConnectPorts) > 0 {
			add(Check{Name: "forward_proxy.connect_ports", Status: "pass", Summary: "CONNECT tunnel ports restricted"})
		} else {
			add(Check{Name: "forward_proxy.connect_ports", Status: "warn", Summary: "all CONNECT destination ports allowed", Fix: "set forward_proxy.connect_ports: [443]"})
		}
		if strings.TrimSpace(cfg.ForwardProxy.EgressProxy) != "" {
			add(Check{Name: "forward_proxy.egress_proxy", Status: "pass", Summary: "strict parent egress proxy chaining configured (no direct fallback)"})
		}
		if cfg.TLSInterception.Enabled {
			checkKeyPerm(add, "tls_interception.ca_key_path", cfg.TLSInterception.CAKeyPath)
		} else {
			add(Check{Name: "tls_interception", Status: "warn", Summary: "R-02: CONNECT HTTPS payloads are opaque without TLS interception", Fix: "enable tls_interception with a local CA or inspect at a trusted gateway"})
		}
	}

	// Control-file protection & MCP posture.
	if cfg.MCPInputScanning.ProtectControlFiles == nil || *cfg.MCPInputScanning.ProtectControlFiles {
		add(Check{Name: "mcp.control_files", Status: "pass", Summary: "built-in control-file write protection active for recognized file tools"})
	} else {
		add(Check{Name: "mcp.control_files", Status: "warn", Summary: "control-file write protection explicitly disabled", Fix: "remove protect_control_files: false"})
	}
	if cfg.MCPToolScanning.PersistBaseline && cfg.MCPToolScanning.BaselineHMACKeyFile != "" {
		checkKeyPerm(add, "mcp.baseline_hmac_key", cfg.MCPToolScanning.BaselineHMACKeyFile)
	} else if cfg.MCPToolScanning.PersistBaseline {
		add(Check{Name: "mcp.baseline_hmac_key", Status: "warn", Summary: "persistent MCP baseline lacks HMAC integrity key", Fix: "set mcp_tool_scanning.baseline_hmac_key_file"})
	}

	// Evidence integrity posture.
	eff := cfg.EffectiveEvidence()
	if eff.Enabled && eff.FailPolicy == config.EvidenceFailClosed {
		add(Check{Name: "evidence.fail_policy", Status: "pass", Summary: "evidence enabled with fail_closed policy"})
	} else {
		add(Check{Name: "evidence.fail_policy", Status: "warn", Summary: "evidence disabled or fail_policy is warn", Fix: "set evidence.enabled: true and evidence.fail_policy: fail_closed"})
	}
	if eff.SigningKeyPath != "" {
		checkKeyPerm(add, "evidence.signing_key", eff.SigningKeyPath)
	} else {
		add(Check{Name: "evidence.signing_key", Status: "warn", Summary: "no Ed25519 receipt signing key configured; receipts will be unsigned", Fix: "run `watchman signing keygen --purpose receipt-signing`"})
	}

	// OS containment truthfulness.
	if cfg.Sandbox.NetworkMode == config.SandboxNetworkDeny {
		if caps.NetworkDeny {
			add(Check{Name: "sandbox.network_mode", Status: "pass", Summary: "network_mode=deny active (OS-enforced)"})
		} else {
			add(Check{Name: "sandbox.network_mode", Status: "fail", Summary: "network_mode=deny unsupported on " + caps.OS, Fix: "enforce egress isolation via firewall/NetworkPolicy"})
		}
	} else {
		add(Check{Name: "sandbox.network_mode", Status: "warn", Summary: "R-01: sandbox.network_mode=inherit allows direct child sockets outside Watchman", Fix: "set sandbox.network_mode: deny or isolate with OS firewall / NetworkPolicy"})
	}

	if strings.TrimSpace(cfg.KillSwitch.Listen) != "" {
		if len(cfg.KillSwitch.Principals) > 0 {
			add(Check{Name: "admin_api.rbac", Status: "pass", Summary: "named RBAC principals configured"})
		} else {
			add(Check{Name: "admin_api.rbac", Status: "warn", Summary: "legacy single-token admin API mode", Fix: "configure kill_switch.principals for viewer/operator/approver/admin separation"})
		}
	}
	return rep
}

func checkListenerBind(add func(Check), name, addr string) {
	if strings.TrimSpace(addr) == "" {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		add(Check{Name: name, Status: "fail", Summary: "invalid listen address: " + addr})
		return
	}
	ip := net.ParseIP(host)
	if host == "localhost" || (ip != nil && ip.IsLoopback()) {
		add(Check{Name: name, Status: "pass", Summary: "loopback-bound (" + addr + ")"})
		return
	}
	add(Check{Name: name, Status: "warn", Summary: "non-loopback bind (" + addr + ") — ensure firewall/NetworkPolicy restricts ingress"})
}

func checkKeyPerm(add func(Check), name, path string) {
	info, err := os.Lstat(path)
	if err != nil {
		add(Check{Name: name, Status: "fail", Summary: "missing or unreadable key file: " + path})
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		add(Check{Name: name, Status: "fail", Summary: "key file must not be a symlink: " + path})
		return
	}
	if secperm.TooPermissive(info.Mode().Perm(), 0o077) {
		add(Check{Name: name, Status: "fail", Summary: "key permissions too permissive (group/other bits set): " + path, Fix: "chmod 600 " + path})
		return
	}
	add(Check{Name: name, Status: "pass", Summary: "present with restricted permissions"})
}
