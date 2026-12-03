// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

const explainMaxFileBytes = 1 << 20 // 1 MiB

var errExplainBlocked = errors.New("explained input blocked by policy")

type offlineExplainResolver struct{}

func (offlineExplainResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if ip := destination.ParseIPLiteral(host); ip != nil {
		return []string{ip.String()}, nil
	}
	// Deterministic public stand-in so pre-DNS layers evaluate offline without network DNS calls.
	return []string{"93.184.216.34"}, nil
}

type explainReport struct {
	Surface      string                       `json:"surface"`
	Target       string                       `json:"target"`
	ConfigFile   string                       `json:"config_file"`
	Mode         string                       `json:"mode"`
	Allowed      bool                         `json:"allowed"`
	Scanner      string                       `json:"scanner,omitempty"`
	Reason       string                       `json:"reason,omitempty"`
	Score        float64                      `json:"score,omitempty"`
	DNSDependent bool                         `json:"dns_dependent,omitempty"`
	DNSNote      string                       `json:"dns_note,omitempty"`
	Stages       []scanner.CheckStage         `json:"stages,omitempty"`
	WarnMatches  []scanner.WarnMatch          `json:"warn_matches,omitempty"`
	Findings     []finding.Finding            `json:"findings,omitempty"`
	Guidance     *scanner.RemediationGuidance `json:"remediation,omitempty"`
}

func explainCmd() *cobra.Command {
	var (
		configFile string
		jsonOutput bool
		filePath   string
		textInput  string
	)

	cmd := &cobra.Command{
		Use:   "explain [url]",
		Short: "Explain URL, file, or text security verdicts and remediation guidance without live network traffic",
		Long: `Evaluate a URL, local text file (--file), or inline text (--text) through
Watchman's detection pipeline without issuing live network requests or mutating
runtime counters, and report stage-by-stage trace and remediation knobs.

Note: runtime MCP tool, shell command, and flight-recorder event explanation
modes belong to later proxy/containment/evidence phases.

Exit codes:
  0  Input allowed (no blocking findings)
  2  Configuration, IO, or usage error
  3  Input blocked by policy or core safety floor`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			modeCount := 0
			if len(args) > 0 {
				modeCount++
			}
			if cmd.Flags().Changed("file") {
				modeCount++
			}
			if cmd.Flags().Changed("text") {
				modeCount++
			}
			if modeCount != 1 || len(args) > 1 {
				return cliutil.ExitCodeError(cliutil.ExitConfig,
					errors.New("provide exactly one input: <url>, --file <path>, or --text <content>"))
			}

			cfg := config.Defaults()
			cfgLabel := "(built-in defaults)"
			if configFile != "" {
				loaded, err := config.Load(configFile)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				cfg = loaded
				cfgLabel = configFile
			}
			bundleResult := rules.MergeIntoConfig(cfg, cliutil.Version)
			for _, w := range bundleResult.Warnings {
				cmd.PrintErrf("watchman: warning: %s\n", w)
			}
			if strictErr := rules.StrictIntegrityError(cfg, bundleResult); strictErr != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, strictErr)
			}

			var rep explainReport
			var err error
			switch {
			case len(args) == 1:
				rep, err = explainURL(cmd.Context(), cfg, cfgLabel, args[0])
			case cmd.Flags().Changed("file"):
				rep, err = explainFile(cmd.Context(), cfg, cfgLabel, filePath)
			default:
				rep, err = explainTextContent(cmd.Context(), cfg, cfgLabel, "text", "<inline>", textInput)
			}
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(rep); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			} else {
				writeExplainReport(cmd, rep)
			}

			if !rep.Allowed {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errExplainBlocked)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path (default: built-in defaults)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output explanation report as JSON")
	cmd.Flags().StringVar(&filePath, "file", "", "inspect and explain verdicts for a local file")
	cmd.Flags().StringVar(&textInput, "text", "", "inspect and explain verdicts for inline text")

	return cmd
}

func explainURL(ctx context.Context, cfg *config.Config, cfgLabel, rawURL string) (explainReport, error) {
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{Resolver: offlineExplainResolver{}})
	if err != nil {
		return explainReport{}, fmt.Errorf("create scanner: %w", err)
	}
	defer sc.Close()

	res := sc.ScanPreflight(ctx, rawURL)
	rep := explainReport{
		Surface:     "url",
		Target:      finding.RedactValue(rawURL),
		ConfigFile:  cfgLabel,
		Mode:        cfg.Mode,
		Allowed:     res.Allowed,
		Scanner:     res.Scanner,
		Reason:      res.Reason,
		Score:       res.Score,
		Stages:      res.Stages,
		WarnMatches: res.WarnMatches,
		Findings:    res.Findings(rawURL),
	}

	// Mark DNS dependency when pipeline passed or blocked only on runtime stages after hostname.
	for i := range rep.Stages {
		if rep.Stages[i].Stage == "ssrf_dns" && destination.ParseIPLiteral(extractURLHost(rawURL)) == nil {
			rep.DNSDependent = true
			rep.DNSNote = "offline explain: external DNS resolution is simulated with a placeholder public IP; live proxy runtime resolves hostnames and enforces resolved SSRF IP rules"
			rep.Stages[i].Reason = "offline simulated public IP (runtime enforces resolved DNS IPs)"
		}
	}

	if !res.Allowed {
		g := scanner.GuidanceForResult(res.Scanner, res.Reason)
		rep.Guidance = &g
	}
	return rep, nil
}

func extractURLHost(raw string) string {
	// Best-effort quick extract only for IP literal detection note.
	if i := len(raw); i == 0 {
		return ""
	}
	_, after, ok := splitCut(raw, "://")
	if !ok {
		return ""
	}
	hostport, _, _ := splitCut(after, "/")
	if _, h, hasUser := splitCut(hostport, "@"); hasUser {
		hostport = h
	}
	host, _, _ := net.SplitHostPort(hostport)
	if host != "" {
		return host
	}
	return hostport
}

func splitCut(s, sep string) (string, string, bool) {
	idx := -1
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			idx = i
			break
		}
	}
	if idx < 0 {
		return s, "", false
	}
	return s[:idx], s[idx+len(sep):], true
}

func explainFile(ctx context.Context, cfg *config.Config, cfgLabel, path string) (explainReport, error) {
	f, err := securefile.OpenRegularNonblocking(path)
	if err != nil {
		return explainReport{}, fmt.Errorf("open file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, explainMaxFileBytes+1))
	if err != nil {
		return explainReport{}, fmt.Errorf("read file %q: %w", path, err)
	}
	if len(data) > explainMaxFileBytes {
		return explainReport{}, fmt.Errorf("file %q exceeds %d bytes", path, explainMaxFileBytes)
	}
	return explainTextContent(ctx, cfg, cfgLabel, "file", path, string(data))
}

func explainTextContent(ctx context.Context, cfg *config.Config, cfgLabel, surface, target, content string) (explainReport, error) {
	sc, err := scanner.New(cfg)
	if err != nil {
		return explainReport{}, fmt.Errorf("create scanner: %w", err)
	}
	defer sc.Close()

	dlpRes := sc.ScanTextForDLP(ctx, content)
	respRes := sc.ScanResponse(ctx, content)
	hiddenFindings := filescan.ScanText(target, content)

	var all []finding.Finding
	all = append(all, dlpRes.Findings("text_dlp", target)...)
	all = append(all, respRes.Findings(target)...)
	for _, hf := range hiddenFindings {
		if hf.Severity == filescan.SeverityLow {
			continue
		}
		all = append(all, finding.Finding{
			ID:       finding.DeterministicID("filescan", target, hf.CodePoint, fmt.Sprintf("%d:%d", hf.Line, hf.Col)),
			Scanner:  "filescan",
			RuleID:   hf.Name,
			Category: finding.CategoryUnicode,
			Severity: string(hf.Severity),
			Action:   config.ActionBlock,
			Location: target,
			Reason:   fmt.Sprintf("%s %s (%s) at line %d col %d", hf.CodePoint, hf.Name, hf.Category, hf.Line, hf.Col),
		})
	}

	allowed := dlpRes.Clean && respRes.Clean
	for _, hf := range hiddenFindings {
		if hf.Severity == filescan.SeverityHigh {
			allowed = false
			break
		}
	}

	rep := explainReport{
		Surface:    surface,
		Target:     target,
		ConfigFile: cfgLabel,
		Mode:       cfg.Mode,
		Allowed:    allowed,
		Findings:   all,
	}
	if !allowed && len(all) > 0 {
		rep.Scanner = all[0].Scanner
		rep.Reason = all[0].Reason
		g := scanner.GuidanceForResult(all[0].Scanner, all[0].Reason)
		if g.OperatorHint == "" {
			g = scanner.RemediationGuidance{
				AgentReason:  "content matched Watchman DLP, prompt-injection, or hidden-Unicode protections",
				OperatorHint: "Remove the flagged content or adjust configurable dlp/response_scanning settings where non-core.",
				PolicyKnob:   "dlp.patterns / response_scanning",
			}
		}
		rep.Guidance = &g
	}
	return rep, nil
}

func writeExplainReport(cmd *cobra.Command, rep explainReport) {
	verdict := "ALLOWED"
	if !rep.Allowed {
		verdict = "BLOCKED"
	}
	cmd.Printf("Surface: %s\n", rep.Surface)
	cmd.Printf("Target:  %s\n", rep.Target)
	cmd.Printf("Config:  %s (mode=%s)\n", rep.ConfigFile, rep.Mode)
	cmd.Printf("Verdict: %s\n", verdict)
	if rep.Scanner != "" {
		cmd.Printf("Scanner: %s\n", rep.Scanner)
	}
	if rep.Reason != "" {
		cmd.Printf("Reason:  %s\n", rep.Reason)
	}
	if rep.DNSDependent && rep.DNSNote != "" {
		cmd.Printf("DNS:     %s\n", rep.DNSNote)
	}
	if len(rep.Stages) > 0 {
		cmd.Println("\nStages:")
		for _, st := range rep.Stages {
			if st.Reason != "" {
				cmd.Printf("  %-20s %-8s %s\n", st.Stage, st.Status, st.Reason)
			} else {
				cmd.Printf("  %-20s %s\n", st.Stage, st.Status)
			}
		}
	}
	if len(rep.Findings) > 0 {
		cmd.Println("\nFindings:")
		for _, f := range rep.Findings {
			cmd.Printf("  [%s] %s (%s): %s\n", f.Action, f.RuleID, f.Category, f.Reason)
		}
	}
	if rep.Guidance != nil {
		cmd.Println("\nRemediation:")
		cmd.Printf("  Agent reason:  %s\n", rep.Guidance.AgentReason)
		cmd.Printf("  Operator hint: %s\n", rep.Guidance.OperatorHint)
		if rep.Guidance.PolicyKnob != "" {
			cmd.Printf("  Config knob:   %s\n", rep.Guidance.PolicyKnob)
		}
	}
}
