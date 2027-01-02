// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"fmt"
	"html"
	"strings"
)

// RenderHTMLReport generates a self-contained, offline, zero-external-resource
// HTML forensic report with strict CSP meta headers and full HTML escaping.
func RenderHTMLReport(rep ExportReport) string {
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Watchman Forensic Evidence Report</title>
<style>
:root{--bg:#07080a;--card:#0e1015;--line:rgba(255,255,255,.11);--ink:#f5f6f8;--muted:#9fa6b5;--ok:#30d158;--warn:#ffd043;--bad:#ff4558;--info:#409cff}
*{box-sizing:border-box}
body{margin:0;padding:32px 24px;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto}
header{border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:24px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;align-items:baseline}
h1{margin:0;font-size:24px;font-weight:500;letter-spacing:-.02em}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font:600 12px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;border:1px solid var(--line)}
.b-ok{color:var(--ok);border-color:rgba(48,209,88,.4);background:rgba(48,209,88,.08)}
.b-bad{color:var(--bad);border-color:rgba(255,69,88,.4);background:rgba(255,69,88,.08)}
.b-warn{color:var(--warn);border-color:rgba(255,208,67,.4);background:rgba(255,208,67,.08)}
.b-info{color:var(--info);border-color:rgba(64,156,255,.4);background:rgba(64,156,255,.08)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.k{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px}
.v{font:500 26px/1 ui-monospace,SFMono-Regular,Menlo,monospace;font-variant-numeric:tabular-nums}
.meta{color:var(--muted);font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;margin-bottom:24px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px}
th{font:500 11px/1 ui-monospace,SFMono-Regular,Menlo,monospace;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);background:rgba(255,255,255,.03)}
tr:last-child td{border-bottom:0}
code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-word}
</style>
</head>
<body><main>`)

	statusClass := "b-info"
	switch rep.VerificationStatus {
	case StatusValid:
		statusClass = "b-ok"
	case StatusInvalid, StatusUntrusted:
		statusClass = "b-bad"
	case StatusIncomplete, StatusUnsupported:
		statusClass = "b-warn"
	}

	_, _ = fmt.Fprintf(&b, `<header><div><h1>Watchman Forensic Evidence Report</h1><div class="meta">Source: %s · Generated: %s</div></div><span class="badge %s">%s</span></header>`,
		html.EscapeString(rep.SourcePath),
		html.EscapeString(rep.GeneratedAt),
		statusClass,
		html.EscapeString(string(rep.VerificationStatus)),
	)

	_, _ = fmt.Fprintf(&b, `<p class="meta">Summary: %s · Chain intact: %t · Authenticity verified: %t · Trusted keys: %d</p>`,
		html.EscapeString(rep.VerificationSummary),
		rep.ChainIntact,
		rep.AuthenticityVerified,
		len(rep.TrustedKeyFingerprints),
	)

	cards := []struct {
		label string
		val   int
	}{
		{"Total Events", rep.TotalEvents},
		{"Allowed", rep.AllowedActions},
		{"Blocked", rep.BlockedActions},
		{"Warnings", rep.WarningEvents},
		{"Approvals", rep.ApprovalRequiredActions},
		{"Verified", rep.VerifiedEvents},
		{"Invalid", rep.InvalidEvidenceCount},
		{"Chain Breaks", rep.MissingOrBrokenChainEntries},
	}
	b.WriteString(`<section class="grid">`)
	for _, c := range cards {
		_, _ = fmt.Fprintf(&b, `<div class="card"><div class="k">%s</div><div class="v">%d</div></div>`,
			html.EscapeString(c.label), c.val)
	}
	b.WriteString(`</section>`)

	if len(rep.Anomalies) > 0 {
		b.WriteString(`<h2>Anomalies</h2><table><thead><tr><th>Status</th><th>Kind</th><th>Seq</th><th>Message</th></tr></thead><tbody>`)
		for _, a := range rep.Anomalies {
			_, _ = fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td><code>%s</code></td><td>%d</td><td>%s</td></tr>`,
				html.EscapeString(string(a.Status)),
				html.EscapeString(a.Kind),
				a.Sequence,
				html.EscapeString(a.Message),
			)
		}
		b.WriteString(`</tbody></table><br>`)
	}

	b.WriteString(`<h2>Event Timeline</h2><table><thead><tr><th>Seq</th><th>Timestamp</th><th>Verdict</th><th>Transport</th><th>Operation</th><th>Target</th><th>Reason</th><th>Sig</th></tr></thead><tbody>`)
	for _, ev := range rep.Events {
		r := ev.Receipt
		vClass := "b-info"
		switch r.Verdict {
		case "ALLOW":
			vClass = "b-ok"
		case "WARN":
			vClass = "b-warn"
		case "BLOCK", "KILL_SWITCH":
			vClass = "b-bad"
		}
		sigLabel := "unverified"
		if ev.CryptographicValid {
			sigLabel = "verified"
		} else if ev.AuthenticityStatus != "" {
			sigLabel = strings.ToLower(string(ev.AuthenticityStatus))
		}
		_, _ = fmt.Fprintf(&b, `<tr><td>%d</td><td><code>%s</code></td><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td><code>%s</code></td></tr>`,
			ev.Sequence,
			html.EscapeString(r.Timestamp),
			vClass,
			html.EscapeString(string(r.Verdict)),
			html.EscapeString(r.Transport),
			html.EscapeString(r.RequestedOperation),
			html.EscapeString(r.Target),
			html.EscapeString(r.Reason),
			html.EscapeString(sigLabel),
		)
	}
	b.WriteString(`</tbody></table></main></body></html>`)
	return b.String()
}
