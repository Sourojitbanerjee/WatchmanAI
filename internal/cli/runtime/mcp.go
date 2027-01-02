// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/tools"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/transport"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/proxy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

var reservedTransportHeaders = map[string]struct{}{
	http.CanonicalHeaderKey("Content-Type"):      {},
	http.CanonicalHeaderKey("Accept"):            {},
	http.CanonicalHeaderKey("Mcp-Session-Id"):    {},
	http.CanonicalHeaderKey("Content-Length"):    {},
	http.CanonicalHeaderKey("Transfer-Encoding"): {},
	http.CanonicalHeaderKey("Host"):              {},
}

func snapshotFromScannerResult(rawURL string, res scanner.Result) (scanner.DialScanSnapshot, bool) {
	return proxy.SnapshotFromResult(rawURL, res)
}

func pinnedDialContext(sc *scanner.Scanner, snap scanner.DialScanSnapshot, hasSnap bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var ptr *scanner.DialScanSnapshot
	if hasSnap {
		ptr = &snap
	}
	return proxy.SafeDialContext(sc, 10*time.Second, ptr)
}

// MCPCmd returns the "watchman mcp" command tree.
func MCPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "MCP & A2A runtime mediation and inspection commands",
	}
	cmd.AddCommand(mcpScanCmd(), mcpProxyCmd(), mcpBaselineCmd(), mcpIntegrityCmd())
	return cmd
}

func mcpScanCmd() *cobra.Command {
	var (
		configFile string
		jsonOut    bool
	)
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan MCP JSON-RPC responses read from stdin",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, bundleRes, err := loadRuntimeConfig(configFile, false, "")
			if err != nil {
				return err
			}
			// Auto-enable response-side tool scanning when omitted.
			if !cfg.MCPToolScanning.Enabled {
				cfg.MCPToolScanning.Enabled = true
				if cfg.MCPToolScanning.Action == "" {
					cfg.MCPToolScanning.Action = config.ActionBlock
				}
			}
			sc, err := scanner.New(cfg)
			if err != nil {
				return fmt.Errorf("create scanner: %w", err)
			}
			defer sc.Close()

			var extraPoison []rules.CompiledToolPoisonRule
			if bundleRes != nil {
				extraPoison = bundleRes.ToolPoison
			}
			ins, err := mcp.NewInspector(cfg, sc, nil, extraPoison)
			if err != nil {
				return err
			}
			ins.AllowUnboundResponses = true

			reader := transport.NewStdioReader(cmd.InOrStdin())
			foundSecurity := false
			foundInspectErr := false
			out := cmd.OutOrStdout()

			for {
				line, rerr := reader.ReadMessage()
				if rerr != nil {
					if errors.Is(rerr, io.EOF) {
						break
					}
					foundInspectErr = true
					if jsonOut {
						b, _ := json.Marshal(decision.Block("mcp_scan", "mcp_framing", "mcp_parse_error", rerr.Error()))
						_, _ = fmt.Fprintln(out, string(b))
					} else {
						_, _ = fmt.Fprintf(out, "UNINSPECTABLE: %s\n", redact.SanitizeLogString(rerr.Error()))
					}
					break
				}
				d, _ := ins.InspectResponse(cmd.Context(), nil, line, nil, "mcp_scan")
				if d.Verdict != decision.VerdictAllow {
					if d.ReasonCode == "mcp_parse_error" || d.ReasonCode == "request_body_inspection_limit" {
						foundInspectErr = true
					} else {
						foundSecurity = true
					}
				}
				if jsonOut {
					b, _ := json.Marshal(d)
					_, _ = fmt.Fprintln(out, string(b))
				} else if d.Verdict != decision.VerdictAllow {
					_, _ = fmt.Fprintf(out, "[%s] %s: %s\n", d.Verdict, d.ReasonCode, d.Summary)
				}
			}

			if foundSecurity {
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errors.New("MCP response findings detected"))
			}
			if foundInspectErr {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("one or more MCP messages could not be inspected"))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit one JSON decision object per message")
	return cmd
}

func mcpBaselineCmd() *cobra.Command {
	var (
		configFile string
		target     string
		inputFile  string
		jsonOut    bool
	)
	cmd := &cobra.Command{
		Use:   "baseline <status|approve>",
		Short: "Show or explicitly approve the persistent MCP tools/list baseline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != "status" && args[0] != "approve" {
				return fmt.Errorf("unknown baseline action %q (use status or approve)", args[0])
			}
			cfg, _, err := loadRuntimeConfig(configFile, false, "")
			if err != nil {
				return err
			}
			dir := cfg.MCPToolPolicy.QuarantineDir
			if dir == "" {
				dir = config.Defaults().MCPToolPolicy.QuarantineDir
			}
			if strings.TrimSpace(target) == "" {
				target = "default"
			}
			path := tools.BaselinePath(dir, target)
			out := cmd.OutOrStdout()
			if args[0] == "status" {
				b, err := tools.NewPersistentToolBaseline(path)
				if err != nil {
					return err
				}
				seeded, hashes := b.Snapshot()
				if jsonOut {
					return json.NewEncoder(out).Encode(struct {
						Path   string            `json:"path"`
						Seeded bool              `json:"seeded"`
						Tools  map[string]string `json:"tools"`
					}{Path: path, Seeded: seeded, Tools: hashes})
				}
				_, _ = fmt.Fprintf(out, "baseline=%s seeded=%t tools=%d\n", path, seeded, len(hashes))
				return nil
			}
			if strings.TrimSpace(inputFile) == "" {
				return fmt.Errorf("--input tools-list.json is required for approve")
			}
			raw, err := securefile.Read(inputFile, securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
			if err != nil {
				return fmt.Errorf("read tools/list input: %w", err)
			}
			b, err := tools.NewPersistentToolBaseline(path)
			if err != nil {
				return err
			}
			n, err := b.ApproveResponse(raw)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "approved %d tool definitions into %s\n", n, path)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&target, "target", "default", "MCP server target identity used to key the baseline")
	cmd.Flags().StringVar(&inputFile, "input", "", "Path to a tools/list JSON-RPC response file for approve")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func mcpProxyCmd() *cobra.Command {
	var (
		configFile         string
		upstreamURL        string
		listenAddr         string
		rawHeaders         []string
		authTokenFile      string
		allowedOrigins     []string
		allowedHosts       []string
		requireInit        bool
		sessionBinding     bool
		responseTimeoutS   int
		auditFormat        string
		agentID            string
		sandboxEnabled     bool
		workspace          string
		evidenceDir        string
		evidenceKey        string
		evidenceFailPolicy string
	)

	cmd := &cobra.Command{
		Use:   "proxy [flags] [-- COMMAND [ARGS...]]",
		Short: "Proxy an MCP server over stdio, HTTP/SSE, or WebSocket with bidirectional inspection",
		Long: `Mediates MCP JSON-RPC traffic between an AI agent and an MCP server:
  - Subprocess stdio: watchman mcp proxy -- npx @modelcontextprotocol/server-filesystem /tmp
  - HTTP/SSE bridge:  watchman mcp proxy --upstream https://mcp.example.com/v1
  - WebSocket bridge: watchman mcp proxy --upstream wss://mcp.example.com/ws
  - HTTP listener:    watchman mcp proxy --listen 127.0.0.1:8889 --upstream http://127.0.0.1:3000/mcp`,
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			var subArgs []string
			if dash >= 0 && dash < len(args) {
				subArgs = args[dash:]
			} else if dash < 0 && len(args) > 0 {
				return fmt.Errorf("unexpected positional args %q; pass subprocess command after --", args)
			}

			cfg, bundleRes, err := loadRuntimeConfig(configFile, false, "")
			if err != nil {
				return err
			}
			// Auto-enable MCP inspection when invoking proxy unless explicitly configured off in YAML.
			if !cfg.MCPInputScanning.Enabled {
				cfg.MCPInputScanning.Enabled = true
				if cfg.MCPInputScanning.Action == "" {
					cfg.MCPInputScanning.Action = config.ActionBlock
				}
			}
			if !cfg.MCPToolScanning.Enabled {
				cfg.MCPToolScanning.Enabled = true
			}
			if sessionBinding {
				cfg.MCPSessionBinding.Enabled = true
				if cfg.MCPSessionBinding.UnknownToolAction == "" {
					cfg.MCPSessionBinding.UnknownToolAction = config.ActionBlock
				}
			}
			if responseTimeoutS > 0 {
				cfg.MCPInputScanning.ResponseTimeoutSeconds = responseTimeoutS
			}
			if sandboxEnabled {
				cfg.Sandbox.Enabled = true
			}
			if workspace != "" {
				cfg.Sandbox.Workspace = workspace
			}
			cfg.ApplyEvidenceOverrides(evidenceDir, evidenceKey, evidenceFailPolicy)
			if err := cfg.ResolveRuntimeCredentials(); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if err := cfg.Validate(); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			warnOptionalMCPControls(cmd, cfg)

			hdrs, err := parseHeaderFlags(rawHeaders)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			sc, err := scanner.New(cfg)
			if err != nil {
				return err
			}
			defer sc.Close()

			auditLogger, err := buildAuditLogger(cfg, auditFormat, "", cmd)
			if err != nil {
				return err
			}
			defer auditLogger.Close()

			eng, err := enforce.New(cfg, enforce.Options{Audit: auditLogger, Scanner: sc})
			if err != nil {
				return err
			}
			defer func() { _ = eng.Close() }()

			var extraPoison []rules.CompiledToolPoisonRule
			if bundleRes != nil {
				extraPoison = bundleRes.ToolPoison
			}
			ins, err := mcp.NewInspector(cfg, sc, auditLogger, extraPoison)
			if err != nil {
				return err
			}
			ins.Adapter = eng
			ins.Evidence = eng
			ins.AgentID = agentID
			ins.RequireInitialized = requireInit
			baselineTarget := upstreamURL
			if baselineTarget == "" && len(subArgs) > 0 {
				baselineTarget = strings.Join(subArgs, " ")
			}
			if err := ins.EnablePersistentBaseline(baselineTarget); err != nil {
				return fmt.Errorf("load persistent MCP tool baseline: %w", err)
			}
			sessStore := eng.Sessions
			timeout := time.Duration(cfg.MCPInputScanning.ResponseTimeoutSeconds) * time.Second

			ctx, stop := signal.NotifyContext(cmd.Context(), shutdownSignals()...)
			defer stop()
			eng.StartSessionReaper(ctx)

			// Mode 1: HTTP listener reverse MCP proxy (--listen + --upstream).
			if listenAddr != "" {
				if upstreamURL == "" {
					return errors.New("--upstream is required when --listen is set")
				}
				return runMCPHTTPListener(ctx, listenAddr, upstreamURL, hdrs, authTokenFile, allowedOrigins, allowedHosts, timeout, sc, eng, ins, sessStore, cmd)
			}

			// Mode 2: stdio -> upstream URL (WS or HTTP/SSE).
			if upstreamURL != "" {
				if len(subArgs) > 0 {
					return errors.New("cannot specify both --upstream and subprocess command after --")
				}
				return runMCPUpstreamBridge(ctx, upstreamURL, hdrs, timeout, agentID, sc, eng, ins, sessStore, cmd)
			}

			// Mode 3: stdio -> child subprocess (-- COMMAND ARGS...).
			if len(subArgs) == 0 {
				return errors.New("provide subprocess command after '--' or specify --upstream")
			}
			err = mcp.RunStdioSubprocess(ctx, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), subArgs[0], subArgs[1:], mcp.ProxyOptions{
				Inspector:       ins,
				Sessions:        sessStore,
				AgentID:         agentID,
				ResponseTimeout: timeout,
				ConnRegistry:    eng.ConnRegistry(),
				Sandbox:         cfg.Sandbox,
			})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitSubprocess, err)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&upstreamURL, "upstream", "", "Upstream MCP HTTP(S) or WS(S) URL")
	cmd.Flags().StringVar(&listenAddr, "listen", "", "Listen address for MCP Streamable HTTP reverse proxy")
	cmd.Flags().StringArrayVar(&rawHeaders, "header", nil, "Extra upstream HTTP header 'Key: Value'")
	cmd.Flags().StringVar(&authTokenFile, "auth-token-file", "", "Bearer token file protecting --listen (required for non-loopback binds)")
	cmd.Flags().StringSliceVar(&allowedOrigins, "allowed-origins", nil, "Allowed Origin values for --listen")
	cmd.Flags().StringSliceVar(&allowedHosts, "allowed-hosts", nil, "Optional extra Host names accepted by --listen (IP literals and localhost are always accepted)")
	cmd.Flags().BoolVar(&requireInit, "require-init", false, "Reject non-initialize calls until initialize completes")
	cmd.Flags().BoolVar(&sessionBinding, "session-binding", false, "Enforce per-session tools/list baseline binding")
	cmd.Flags().IntVar(&responseTimeoutS, "timeout", 0, "Per-response timeout seconds (0 = disabled)")
	cmd.Flags().StringVar(&auditFormat, "audit-format", "", "Audit log format (json or text)")
	cmd.Flags().StringVar(&agentID, "agent", "", "Logical agent identity bound to this MCP proxy session")
	cmd.Flags().BoolVar(&sandboxEnabled, "sandbox", false, "Enable OS workspace isolation when supervising subprocesses")
	cmd.Flags().StringVar(&workspace, "workspace", "", "Validated workspace root for --sandbox subprocesses")
	cmd.Flags().StringVar(&evidenceDir, "evidence-dir", "", "Flight recorder evidence directory path")
	cmd.Flags().StringVar(&evidenceKey, "evidence-key", "", "Ed25519 signing private key path for security receipts")
	cmd.Flags().StringVar(&evidenceFailPolicy, "evidence-fail-policy", "", "Evidence persistence failure policy (warn or fail_closed)")

	return cmd
}

func runMCPHTTPListener(
	ctx context.Context,
	listenAddr, upstreamURL string,
	hdrs http.Header,
	authTokenFile string,
	allowedOrigins []string,
	allowedHosts []string,
	timeout time.Duration,
	sc *scanner.Scanner,
	eng *enforce.Engine,
	ins *mcp.Inspector,
	sessStore *session.Store,
	cmd *cobra.Command,
) error {
	if err := validateMCPListenerExposure(listenAddr, authTokenFile); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	scanRes := sc.Scan(ctx, upstreamURL)
	if !scanRes.Allowed {
		return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("upstream %s denied by scanner (%s): %s", redact.URL(upstreamURL), scanRes.Scanner, scanRes.Reason))
	}
	snap, hasSnap := snapshotFromScannerResult(upstreamURL, scanRes)
	var authToken string
	if authTokenFile != "" {
		var err error
		authToken, err = readSecureTokenFile(authTokenFile)
		if err != nil {
			return err
		}
	}
	handler, err := mcp.NewHTTPHandler(mcp.HTTPOptions{
		UpstreamURL:      upstreamURL,
		UpstreamHeaders:  hdrs,
		DialContext:      pinnedDialContext(sc, snap, hasSnap),
		RequestTimeout:   timeout,
		RequireAuthToken: authToken,
		AllowedOrigins:   allowedOrigins,
		AllowedHosts:     mcpListenerAllowedHosts(listenAddr, allowedHosts),
		ConnRegistry:     eng.ConnRegistry(),
	}, ins, sessStore)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	ln = newLimitListener(ln, 2048)
	srv := &http.Server{
		Handler:           handler,
		MaxHeaderBytes:    65536,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "watchman mcp HTTP proxy listening on %s -> %s\n", ln.Addr().String(), redact.URL(upstreamURL))
	errCh := make(chan error, 1)
	go func() {
		if serr := srv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			errCh <- serr
		}
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case serr := <-errCh:
		return serr
	}
}

func runMCPUpstreamBridge(
	ctx context.Context,
	upstreamURL string,
	hdrs http.Header,
	timeout time.Duration,
	agentID string,
	sc *scanner.Scanner,
	eng *enforce.Engine,
	ins *mcp.Inspector,
	sessStore *session.Store,
	cmd *cobra.Command,
) error {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil {
		return fmt.Errorf("invalid --upstream URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	var scanRes scanner.Result
	if scheme == "ws" || scheme == "wss" {
		scanRes = sc.ScanWebSocket(ctx, upstreamURL)
	} else {
		scanRes = sc.Scan(ctx, upstreamURL)
	}
	if !scanRes.Allowed {
		return cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("MCP upstream %s denied by scanner (%s): %s", redact.URL(upstreamURL), scanRes.Scanner, scanRes.Reason))
	}
	snap, hasSnap := snapshotFromScannerResult(upstreamURL, scanRes)
	dialFn := pinnedDialContext(sc, snap, hasSnap)
	opts := mcp.ProxyOptions{
		Inspector:       ins,
		Sessions:        sessStore,
		AgentID:         agentID,
		ResponseTimeout: timeout,
		ConnRegistry:    eng.ConnRegistry(),
	}
	if scheme == "ws" || scheme == "wss" {
		return mcp.RunWSProxy(ctx, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), upstreamURL, dialFn, opts)
	}
	return mcp.RunHTTPBridge(ctx, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), mcp.HTTPOptions{
		UpstreamURL:     upstreamURL,
		UpstreamHeaders: hdrs,
		DialContext:     dialFn,
		RequestTimeout:  timeout,
	}, opts)
}

func isLoopbackListenHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateMCPListenerExposure(listenAddr, authTokenFile string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("invalid MCP listen address %q: %w", listenAddr, err)
	}
	if isLoopbackListenHost(host) {
		return nil
	}
	if strings.TrimSpace(authTokenFile) == "" {
		return fmt.Errorf("MCP listener %q is not loopback and requires a bearer token file (--auth-token-file or --mcp-auth-token-file)", listenAddr)
	}
	return nil
}

func mcpListenerAllowedHosts(listenAddr string, extra []string) []string {
	out := append([]string(nil), extra...)
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return out
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h != "" && h != "0.0.0.0" && h != "::" {
		out = append(out, h)
	}
	return out
}

func warnOptionalMCPControls(cmd *cobra.Command, cfg *config.Config) {
	if cmd == nil || cfg == nil {
		return
	}
	var disabled []string
	if !cfg.MCPToolPolicy.Enabled {
		disabled = append(disabled, "mcp_tool_policy")
	}
	if !cfg.MCPSessionBinding.Enabled {
		disabled = append(disabled, "mcp_session_binding")
	}
	if !cfg.ToolChainDetection.Enabled {
		disabled = append(disabled, "tool_chain_detection")
	}
	if len(disabled) > 0 {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "watchman mcp warning: optional MCP controls disabled: %s\n", strings.Join(disabled, ", "))
	}
}

func parseHeaderFlags(raw []string) (http.Header, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	h := make(http.Header, len(raw))
	for _, entry := range raw {
		k, v, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, errors.New("--header expects 'Key: Value' format")
		}
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, " \t\r\n") {
			return nil, errors.New("--header key is empty or invalid")
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, errors.New("--header value contains control characters")
		}
		canon := http.CanonicalHeaderKey(k)
		if _, reserved := reservedTransportHeaders[canon]; reserved {
			return nil, fmt.Errorf("--header %q is reserved for Watchman MCP transport integrity", k)
		}
		h.Add(canon, strings.TrimSpace(v))
	}
	return h, nil
}
