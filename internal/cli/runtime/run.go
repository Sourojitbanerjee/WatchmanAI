// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package runtime implements Watchman's live proxy server and MCP mediation CLI commands.
package runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/proxy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 15 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultIdleTimeout       = 120 * time.Second
	defaultShutdownTimeout   = 5 * time.Second
	defaultAdminMaxConns     = 256
)

// ServerOpts configures Watchman's combined network & MCP runtime server.
type ServerOpts struct {
	ConfigFile         string
	Mode               string
	ModeChanged        bool
	Listen             string
	ListenChanged      bool
	EnableForward      bool
	EnableWebSocket    bool
	MCPListen          string
	MCPUpstream        string
	MCPAuthTokenFile   string
	MCPAllowedOrigins  []string
	MCPAllowedHosts    []string
	AdminListen        string
	AdminTokenFile     string
	AuditFormat        string
	AuditFile          string
	EvidenceDir        string
	EvidenceKey        string
	EvidenceFailPolicy string
}

// RunCmd returns the "watchman run" cobra command.
func RunCmd() *cobra.Command {
	var opts ServerOpts

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Start the Watchman network and MCP security proxy",
		Long: `Starts Watchman's runtime mediation server:
  - Fetch Proxy:     /fetch?url=... with SSRF/DLP/injection & Browser Shield controls
  - Forward Proxy:   HTTP proxy & CONNECT tunnels with DNS-rebinding-safe dial pinning
  - TLS MITM:        Optional local-CA HTTPS inspection when tls_interception.enabled=true
  - WebSocket Proxy: Bidirectional text frame inspection, compression stripping, frame limits
  - MCP Listener:    Optional Streamable HTTP/SSE MCP proxy (--mcp-listen + --mcp-upstream)`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.ModeChanged = cmd.Flags().Changed("mode")
			opts.ListenChanged = cmd.Flags().Changed("listen")
			ctx, stop := signal.NotifyContext(cmd.Context(), shutdownSignals()...)
			defer stop()
			return StartServer(ctx, opts, cmd)
		},
	}

	cmd.Flags().StringVarP(&opts.ConfigFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&opts.Mode, "mode", "", "Override posture mode (strict, balanced, audit, permissive)")
	cmd.Flags().StringVar(&opts.Listen, "listen", "", "Proxy listen address (default from config fetch_proxy.listen)")
	cmd.Flags().BoolVar(&opts.EnableForward, "forward", false, "Enable Forward HTTP & CONNECT proxy regardless of config")
	cmd.Flags().BoolVar(&opts.EnableWebSocket, "ws", false, "Enable WebSocket proxy regardless of config")
	cmd.Flags().StringVar(&opts.MCPListen, "mcp-listen", "", "Optional HTTP listen address for MCP Streamable HTTP proxy")
	cmd.Flags().StringVar(&opts.MCPUpstream, "mcp-upstream", "", "Upstream MCP HTTP URL paired with --mcp-listen")
	cmd.Flags().StringVar(&opts.MCPAuthTokenFile, "mcp-auth-token-file", "", "Bearer token file authenticating clients to --mcp-listen (required for non-loopback binds)")
	cmd.Flags().StringSliceVar(&opts.MCPAllowedOrigins, "mcp-allowed-origins", nil, "Optional allowed CORS/Origin headers for --mcp-listen")
	cmd.Flags().StringSliceVar(&opts.MCPAllowedHosts, "mcp-allowed-hosts", nil, "Optional extra Host names accepted by --mcp-listen (IP literals and localhost are always accepted)")
	cmd.Flags().StringVar(&opts.AdminListen, "admin-listen", "", "Optional authenticated admin API listen address (default from config kill_switch.listen)")
	cmd.Flags().StringVar(&opts.AdminTokenFile, "admin-token-file", "", "Optional bearer token file authenticating --admin-listen")
	cmd.Flags().StringVar(&opts.AuditFormat, "audit-format", "", "Audit format override (json or text)")
	cmd.Flags().StringVar(&opts.AuditFile, "audit-file", "", "Optional audit log file path")
	cmd.Flags().StringVar(&opts.EvidenceDir, "evidence-dir", "", "Flight recorder evidence directory path")
	cmd.Flags().StringVar(&opts.EvidenceKey, "evidence-key", "", "Ed25519 signing private key path for security receipts")
	cmd.Flags().StringVar(&opts.EvidenceFailPolicy, "evidence-fail-policy", "", "Evidence persistence failure policy (warn or fail_closed)")

	return cmd
}

// StartServer builds and runs the configured proxy server(s) until ctx cancels.
func StartServer(ctx context.Context, opts ServerOpts, cmd *cobra.Command) error {
	cfg, bundleRes, err := loadRuntimeConfig(opts.ConfigFile, opts.ModeChanged, opts.Mode)
	if err != nil {
		return err
	}
	if opts.ListenChanged && opts.Listen != "" {
		cfg.FetchProxy.Listen = opts.Listen
	}
	if opts.EnableForward {
		cfg.ForwardProxy.Enabled = true
	}
	if opts.EnableWebSocket {
		cfg.WebSocketProxy.Enabled = true
	}
	if opts.AdminListen != "" {
		cfg.KillSwitch.Listen = opts.AdminListen
	}
	if opts.AdminTokenFile != "" {
		cfg.KillSwitch.APIToken = ""
		cfg.KillSwitch.APITokenFile = opts.AdminTokenFile
	}
	cfg.ApplyEvidenceOverrides(opts.EvidenceDir, opts.EvidenceKey, opts.EvidenceFailPolicy)
	if err := cfg.ResolveRuntimeCredentials(); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if err := cfg.Validate(); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if cfg.KillSwitch.Listen != "" && cfg.KillSwitchAPIToken() == "" && len(cfg.KillSwitch.Principals) == 0 {
		return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("admin listener requires kill_switch.principals, kill_switch.api_token, kill_switch.api_token_file, --admin-token-file, or "+config.EnvKillSwitchAPIToken))
	}

	sc, err := scanner.New(cfg)
	if err != nil {
		return fmt.Errorf("initialize scanner: %w", err)
	}
	defer sc.Close()

	auditLogger, err := buildAuditLogger(cfg, opts.AuditFormat, opts.AuditFile, cmd)
	if err != nil {
		return err
	}
	defer auditLogger.Close()

	eng, err := enforce.New(cfg, enforce.Options{Audit: auditLogger, Scanner: sc})
	if err != nil {
		return fmt.Errorf("initialize enforcement engine: %w", err)
	}
	defer func() { _ = eng.Close() }()
	eng.StartSessionReaper(ctx)

	// Listen for SIGUSR1 to toggle emergency kill switch on Unix hosts cleanly.
	if sigs := killSwitchSignals(); len(sigs) > 0 {
		ksSigCh := make(chan os.Signal, 2)
		signal.Notify(ksSigCh, sigs...)
		defer signal.Stop(ksSigCh)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case _, ok := <-ksSigCh:
					if !ok {
						return
					}
					eng.KillSwitch.ToggleSignal()
				}
			}
		}()
	}

	p, err := proxy.New(cfg, sc, auditLogger, proxy.WithEngine(eng))
	if err != nil {
		return err
	}

	listenAddr := cfg.FetchProxy.Listen
	if listenAddr == "" {
		listenAddr = config.DefaultListen
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	ln = newLimitListener(ln, cfg.RuntimeLimits.MaxConcurrentConnections)

	readHeaderTimeout := time.Duration(cfg.RuntimeLimits.ReadHeaderTimeoutSeconds) * time.Second
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = defaultReadHeaderTimeout
	}
	readTimeout := time.Duration(cfg.RuntimeLimits.ReadTimeoutSeconds) * time.Second
	if readTimeout <= 0 {
		readTimeout = defaultReadTimeout
	}
	writeTimeout := time.Duration(cfg.RuntimeLimits.WriteTimeoutSeconds) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = defaultWriteTimeout
	}
	idleTimeout := time.Duration(cfg.RuntimeLimits.IdleTimeoutSeconds) * time.Second
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	shutdownTimeout := time.Duration(cfg.RuntimeLimits.ShutdownTimeoutSeconds) * time.Second
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultShutdownTimeout
	}
	maxHeaderBytes := cfg.RuntimeLimits.MaxHeaderBytes
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = 65536
	}

	srv := &http.Server{
		Handler:           p,
		MaxHeaderBytes:    maxHeaderBytes,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}

	var mcpSrv *http.Server
	var mcpLn net.Listener
	if opts.MCPListen != "" || opts.MCPUpstream != "" {
		if opts.MCPListen == "" || opts.MCPUpstream == "" {
			_ = ln.Close()
			return errors.New("--mcp-listen and --mcp-upstream must both be supplied together")
		}
		var extraPoison []rules.CompiledToolPoisonRule
		if bundleRes != nil {
			extraPoison = bundleRes.ToolPoison
		}
		mcpHandler, mErr := buildMCPHTTPListener(ctx, cfg, sc, auditLogger, eng, extraPoison, opts)
		if mErr != nil {
			_ = ln.Close()
			return mErr
		}
		warnOptionalMCPControls(cmd, cfg)
		mcpLn, err = net.Listen("tcp", opts.MCPListen)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("listen mcp %s: %w", opts.MCPListen, err)
		}
		mcpLn = newLimitListener(mcpLn, cfg.RuntimeLimits.MaxConcurrentConnections)
		mcpSrv = &http.Server{
			Handler:           mcpHandler,
			MaxHeaderBytes:    maxHeaderBytes,
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
		}
	}

	var adminSrv *http.Server
	var adminLn net.Listener
	if cfg.KillSwitch.Listen != "" {
		eng.KillSwitch.SetSeparateAPIPort(true)
		adminLn, err = net.Listen("tcp", cfg.KillSwitch.Listen)
		if err != nil {
			_ = ln.Close()
			if mcpLn != nil {
				_ = mcpLn.Close()
			}
			return fmt.Errorf("listen admin %s: %w", cfg.KillSwitch.Listen, err)
		}
		adminLn = newLimitListener(adminLn, adminMaxConns(cfg))
		adminTLSCfg, tlsErr := buildAdminTLSConfig(cfg.KillSwitch)
		if tlsErr != nil {
			_ = adminLn.Close()
			_ = ln.Close()
			if mcpLn != nil {
				_ = mcpLn.Close()
			}
			return fmt.Errorf("admin TLS setup: %w", tlsErr)
		}
		if adminTLSCfg != nil {
			adminLn = tls.NewListener(adminLn, adminTLSCfg)
		}
		adminSrv = &http.Server{
			Handler:           enforce.NewAdminHandler(eng),
			MaxHeaderBytes:    maxHeaderBytes,
			ReadHeaderTimeout: readHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       idleTimeout,
		}
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "watchman proxy listening on %s (mode=%s forward=%v ws=%v tls_mitm=%v policy=%s)\n",
		ln.Addr().String(), cfg.Mode, cfg.ForwardProxy.Enabled, cfg.WebSocketProxy.Enabled, cfg.TLSInterception.Enabled, cfg.CanonicalPolicyHash()[:12])
	if mcpLn != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "watchman MCP HTTP listener on %s -> %s\n", mcpLn.Addr().String(), redact.URL(opts.MCPUpstream))
	}
	if adminLn != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "watchman admin API listening on %s (bearer-auth enabled)\n", adminLn.Addr().String())
	}

	errCh := make(chan error, 3)
	var serveWG sync.WaitGroup
	serveWG.Add(1)
	go func() {
		defer serveWG.Done()
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	if mcpSrv != nil {
		serveWG.Add(1)
		go func() {
			defer serveWG.Done()
			if serveErr := mcpSrv.Serve(mcpLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- serveErr
			}
		}()
	}
	if adminSrv != nil {
		serveWG.Add(1)
		go func() {
			defer serveWG.Done()
			if serveErr := adminSrv.Serve(adminLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- serveErr
			}
		}()
	}

	shutdownAll := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = ln.Close()
		if mcpLn != nil {
			_ = mcpLn.Close()
		}
		if adminLn != nil {
			_ = adminLn.Close()
		}
		_ = srv.Shutdown(shutCtx)
		if mcpSrv != nil {
			_ = mcpSrv.Shutdown(shutCtx)
		}
		if adminSrv != nil {
			_ = adminSrv.Shutdown(shutCtx)
		}
		serveWG.Wait()
	}

	select {
	case <-ctx.Done():
		shutdownAll()
		return nil
	case sErr := <-errCh:
		shutdownAll()
		return sErr
	}
}

func buildAdminTLSConfig(ks config.KillSwitch) (*tls.Config, error) {
	cf := strings.TrimSpace(ks.TLSCertFile)
	kf := strings.TrimSpace(ks.TLSKeyFile)
	caf := strings.TrimSpace(ks.TLSClientCAFile)
	if cf == "" && kf == "" {
		if caf != "" {
			return nil, errors.New("tls_client_ca_file requires tls_cert_file and tls_key_file")
		}
		return nil, nil
	}
	if cf == "" || kf == "" {
		return nil, errors.New("tls_cert_file and tls_key_file must both be set")
	}
	cert, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if caf != "" {
		caPEM, err := securefile.Read(caf, securefile.Options{
			MaxBytes:      1024 * 1024,
			RejectSymlink: true,
		})
		if err != nil {
			return nil, fmt.Errorf("read tls_client_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("failed to parse tls_client_ca_file PEM")
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

func loadRuntimeConfig(path string, modeChanged bool, modeOverride string) (*config.Config, *rules.LoadResult, error) {
	var cfg *config.Config
	var err error
	if path != "" {
		cfg, err = config.LoadForRuntime(path)
		if err != nil {
			return nil, nil, fmt.Errorf("loading config %q: %w", path, err)
		}
	} else {
		cfg, err = cliutil.LoadConfigOrDefault("")
		if err != nil {
			return nil, nil, err
		}
		_ = cfg.ResolveRuntimeCredentials()
	}
	cfg = cfg.Clone()
	if modeChanged && modeOverride != "" {
		cfg.Mode = modeOverride
	}
	bundleRes := rules.MergeIntoConfig(cfg, cliutil.DisplayVersion())
	if err := rules.StrictIntegrityError(cfg, bundleRes); err != nil {
		return nil, bundleRes, cliutil.ExitCodeError(cliutil.ExitSecurity, err)
	}
	return cfg, bundleRes, nil
}

func buildAuditLogger(cfg *config.Config, formatOverride, fileOverride string, cmd *cobra.Command) (*audit.Logger, error) {
	format := cfg.Logging.Format
	if formatOverride != "" {
		format = formatOverride
	}
	outMode := cfg.Logging.Output
	filePath := cfg.Logging.File
	if fileOverride != "" {
		outMode = "file"
		filePath = fileOverride
	}
	opts := audit.Options{
		Format:         format,
		Output:         outMode,
		FilePath:       filePath,
		IncludeAllowed: cfg.Logging.IncludeAllowed,
		IncludeBlocked: cfg.Logging.IncludeBlocked,
		Level:          cfg.Logging.Level,
	}
	if filePath == "" && (outMode == "" || outMode == "stdout" || outMode == "stderr") {
		opts.Stream = cmd.ErrOrStderr()
	}
	return audit.New(opts)
}

func buildMCPHTTPListener(
	ctx context.Context,
	cfg *config.Config,
	sc *scanner.Scanner,
	auditLog *audit.Logger,
	eng *enforce.Engine,
	extraPoison []rules.CompiledToolPoisonRule,
	opts ServerOpts,
) (http.Handler, error) {
	if err := validateMCPListenerExposure(opts.MCPListen, opts.MCPAuthTokenFile); err != nil {
		return nil, cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	scanRes := sc.Scan(ctx, opts.MCPUpstream)
	if !scanRes.Allowed {
		return nil, cliutil.ExitCodeError(cliutil.ExitSecurity, fmt.Errorf("MCP upstream %s denied by scanner (%s): %s", redact.URL(opts.MCPUpstream), scanRes.Scanner, scanRes.Reason))
	}
	snap, hasSnap := snapshotFromScannerResult(opts.MCPUpstream, scanRes)
	var authToken string
	if opts.MCPAuthTokenFile != "" {
		var err error
		authToken, err = readSecureTokenFile(opts.MCPAuthTokenFile)
		if err != nil {
			return nil, fmt.Errorf("read MCP listener auth token: %w", err)
		}
	}
	ins, err := mcp.NewInspector(cfg, sc, auditLog, extraPoison)
	if err != nil {
		return nil, err
	}
	if eng != nil {
		ins.Adapter = eng
		ins.Evidence = eng
	}
	if err := ins.EnablePersistentBaseline(opts.MCPUpstream); err != nil {
		return nil, fmt.Errorf("load persistent MCP tool baseline: %w", err)
	}
	sessStore := eng.Sessions
	if sessStore == nil {
		sessStore = session.NewStore(session.StoreOptions{MaxSessions: max(256, cfg.MCPSessionBinding.MaxSessions)})
	}
	return mcp.NewHTTPHandler(mcp.HTTPOptions{
		UpstreamURL:      opts.MCPUpstream,
		DialContext:      pinnedDialContext(sc, snap, hasSnap),
		RequireAuthToken: authToken,
		AllowedOrigins:   opts.MCPAllowedOrigins,
		AllowedHosts:     mcpListenerAllowedHosts(opts.MCPListen, opts.MCPAllowedHosts),
		ConnRegistry:     eng.ConnRegistry(),
	}, ins, sessStore)
}

func adminMaxConns(cfg *config.Config) int {
	if cfg == nil || cfg.RuntimeLimits.MaxConcurrentConnections <= 0 || cfg.RuntimeLimits.MaxConcurrentConnections > defaultAdminMaxConns {
		return defaultAdminMaxConns
	}
	return cfg.RuntimeLimits.MaxConcurrentConnections
}

func readSecureTokenFile(path string) (string, error) {
	rawTok, err := securefile.Read(path, securefile.Options{
		MaxBytes:        4096,
		DisallowedPerms: securefile.DisallowGroupOrWorldAccess,
		RejectSymlink:   true,
	})
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(rawTok))
	if tok == "" {
		return "", errors.New("token file is empty")
	}
	return tok, nil
}
