// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domev "github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
)

func serveCmd() *cobra.Command {
	var (
		configFile  string
		storagePath string
		listen      string
		tokenFile   string
		allowRemote bool
		pubKeys     []string
		requireSig  bool
	)
	cmd := &cobra.Command{
		Use:   "serve [path]",
		Short: "Serve a read-only, CSP-hardened local evidence console backed by live flight-recorder data",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, eff, defDir, err := loadEffectiveEvidenceConfig(configFile, storagePath, "", pubKeys)
			if err != nil {
				return err
			}
			src := firstNonEmptyArg(args, firstNonEmpty(eff.StoragePath, defDir))
			if strings.TrimSpace(listen) == "" {
				listen = "127.0.0.1:8891"
			}
			host, port, err := net.SplitHostPort(listen)
			if err != nil || port == "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("invalid --listen %q", listen))
			}
			loopback := isServeLoopbackHost(host)
			token, err := remote.LoadBearerToken(tokenFile)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--token-file: %w", err))
			}
			if !loopback && (!allowRemote || token == "") {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("non-loopback --listen requires both --allow-remote and --token-file"))
			}
			trusted, err := loadTrustedKeysFromConfigAndFlags(eff, pubKeys)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			handler := newEvidenceServeHandler(src, trusted, requireSig || eff.VerificationRequired, token)
			srv := &http.Server{
				Addr:              listen,
				Handler:           handler,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       10 * time.Second,
				WriteTimeout:      15 * time.Second,
				IdleTimeout:       60 * time.Second,
				MaxHeaderBytes:    16 * 1024,
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf("listen %s: %w", listen, err))
			}
			cmd.Printf("Watchman evidence console listening on http://%s (read-only, source=%s, auth=%t)\n",
				ln.Addr().String(), src, token != "")

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() {
				<-ctx.Done()
				shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shCtx)
			}()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().StringVar(&storagePath, "storage-path", "", "Flight-recorder storage directory")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8891", "listen address (loopback by default)")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "optional bearer token file (required for non-loopback)")
	cmd.Flags().BoolVar(&allowRemote, "allow-remote", false, "allow non-loopback binding (requires --token-file)")
	cmd.Flags().StringSliceVar(&pubKeys, "pub", nil, "trusted Ed25519 public key file(s) or literals")
	cmd.Flags().BoolVar(&requireSig, "require-signature", false, "require valid Ed25519 signatures")
	return cmd
}

func newEvidenceServeHandler(src string, trusted []ed25519.PublicKey, requireSig bool, token string) http.Handler {
	tokenSum := sha256.Sum256([]byte(token))
	hasAuth := token != ""
	checkAuth := func(r *http.Request) bool {
		if !hasAuth {
			return true
		}
		hdr := r.Header.Get("Authorization")
		got, ok := strings.CutPrefix(hdr, "Bearer ")
		if !ok || strings.TrimSpace(got) == "" {
			return false
		}
		gotSum := sha256.Sum256([]byte(strings.TrimSpace(got)))
		return subtle.ConstantTimeCompare(gotSum[:], tokenSum[:]) == 1
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /api/v1/report", func(w http.ResponseWriter, r *http.Request) {
		setConsoleSecurityHeaders(w, false)
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		res, err := domev.VerifyPath(src, domev.VerifyOptions{
			TrustedPublicKeys: trusted,
			RequireSignature:  requireSig,
		})
		if err != nil {
			http.Error(w, "evidence verification error", http.StatusInternalServerError)
			return
		}
		rep := domev.BuildExportReport(res, domev.ExportOptions{})
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(rep)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		setConsoleSecurityHeaders(w, true)
		if !checkAuth(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="watchman-evidence"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(evidenceConsoleHTML))
	})
	return mux
}

func setConsoleSecurityHeaders(w http.ResponseWriter, htmlDoc bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if htmlDoc {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	}
}

func isServeLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

const evidenceConsoleHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Watchman Evidence Console</title>
<style>
:root{--bg:#060709;--panel:#0d0f14;--line:rgba(255,255,255,.10);--ink:#f4f6f9;--muted:#96a0b3;--ok:#30d158;--warn:#ffd043;--bad:#ff4558;--accent:#409cff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:20px 28px;border-bottom:1px solid var(--line)}
h1{margin:0;font-size:19px;font-weight:500;letter-spacing:-.02em}
main{max-width:1280px;margin:0 auto;padding:24px 28px}
.controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:20px}
input,select,button{background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 12px;font:13px ui-monospace,SFMono-Regular,Menlo,monospace}
button{cursor:pointer}
button:hover{border-color:rgba(255,255,255,.28)}
.badge{padding:4px 10px;border-radius:999px;font:600 12px ui-monospace,SFMono-Regular,Menlo,monospace;border:1px solid var(--line)}
.ok{color:var(--ok);border-color:rgba(48,209,88,.45)}
.bad{color:var(--bad);border-color:rgba(255,69,88,.45)}
.warn{color:var(--warn);border-color:rgba(255,208,67,.45)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.k{font:500 11px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.v{margin-top:6px;font:500 24px/1 ui-monospace,SFMono-Regular,Menlo,monospace;font-variant-numeric:tabular-nums}
.wrap{overflow:auto;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
table{width:100%;border-collapse:collapse;min-width:760px}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:12.5px}
th{font:500 11px ui-monospace,SFMono-Regular,Menlo,monospace;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);background:rgba(255,255,255,.03)}
tr:last-child td{border-bottom:0}
code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-word}
</style>
</head>
<body>
<header>
  <h1>Watchman Evidence Console <span style="color:var(--muted);font-weight:400">/ live read-only</span></h1>
  <span id="status" class="badge">LOADING</span>
</header>
<main>
  <div id="cards" class="grid"></div>
  <div class="controls">
    <select id="verdict"><option value="">All verdicts</option><option>allow</option><option>warn</option><option>block</option><option>require_approval</option><option>contain</option><option>kill_switch</option></select>
    <input id="query" type="search" placeholder="Filter target, operation, reason...">
    <button id="refresh" type="button">Refresh</button>
    <span id="meta" style="color:var(--muted);font:12px ui-monospace,SFMono-Regular,Menlo,monospace"></span>
  </div>
  <div class="wrap">
    <table>
      <thead><tr><th>Seq</th><th>Time</th><th>Verdict</th><th>Transport</th><th>Operation</th><th>Target</th><th>Reason</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
</main>
<script>
const statusEl = document.getElementById('status');
const cardsEl = document.getElementById('cards');
const rowsEl = document.getElementById('rows');
const metaEl = document.getElementById('meta');
const verdictEl = document.getElementById('verdict');
const queryEl = document.getElementById('query');
let report = null;

function render() {
  if (!report) return;
  statusEl.textContent = report.verification_status || 'UNKNOWN';
  statusEl.className = 'badge ' + (report.verification_status === 'VALID' ? 'ok' : (report.verification_status === 'INVALID' || report.verification_status === 'UNTRUSTED' ? 'bad' : 'warn'));
  cardsEl.textContent = '';
  [
    ['Total', report.total_events],
    ['Allowed', report.allowed_actions],
    ['Blocked', report.blocked_actions],
    ['Warnings', report.warning_events],
    ['Approvals', report.approval_required_actions],
    ['Verified', report.verified_events],
    ['Invalid', report.invalid_evidence_count],
    ['Breaks', report.missing_or_broken_chain_entries]
  ].forEach(([k, v]) => {
    const c = document.createElement('div'); c.className = 'card';
    const ke = document.createElement('div'); ke.className = 'k'; ke.textContent = k;
    const ve = document.createElement('div'); ve.className = 'v'; ve.textContent = String(v ?? 0);
    c.append(ke, ve); cardsEl.append(c);
  });
  const fv = verdictEl.value;
  const fq = queryEl.value.trim().toLowerCase();
  const events = (report.events || []).filter(e => {
    const r = e.receipt || {};
    if (fv && r.verdict !== fv) return false;
    if (fq) {
      const hay = [r.target, r.requested_operation, r.reason_code, r.reason, r.transport].join(' ').toLowerCase();
      if (!hay.includes(fq)) return false;
    }
    return true;
  });
  rowsEl.textContent = '';
  events.forEach(e => {
    const r = e.receipt || {};
    const tr = document.createElement('tr');
    [
      e.sequence,
      r.timestamp || '',
      r.verdict || '',
      r.transport || '',
      r.requested_operation || '',
      r.target || '',
      r.reason_code || r.reason || ''
    ].forEach(val => {
      const td = document.createElement('td');
      const code = document.createElement('code');
      code.textContent = String(val ?? '');
      td.append(code);
      tr.append(td);
    });
    rowsEl.append(tr);
  });
  metaEl.textContent = events.length + ' shown · chain_intact=' + Boolean(report.chain_intact);
}

async function load() {
  try {
    const res = await fetch('/api/v1/report', {cache: 'no-store'});
    if (!res.ok) throw new Error('HTTP ' + res.status);
    report = await res.json();
    render();
  } catch (err) {
    statusEl.textContent = 'ERROR';
    statusEl.className = 'badge bad';
    metaEl.textContent = String(err);
  }
}

verdictEl.addEventListener('change', render);
queryEl.addEventListener('input', render);
document.getElementById('refresh').addEventListener('click', load);
load();
</script>
</body>
</html>`
