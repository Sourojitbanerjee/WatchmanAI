# Product Hunt Launch Kit — WatchmanAI v0.2.0

> Draft copy ready for manual submission on Product Hunt once your live production URL is verified. Nothing has been posted automatically.

## Listing Fields

- **Name:** WatchmanAI
- **Tagline (57 chars):** Free open-source firewall that keeps AI agents in bounds
- **Topics:** Developer Tools, Artificial Intelligence, Open Source, Security, Privacy
- **Pricing:** Free (Apache-2.0 open source)
- **Website URL:** `<your live non-www production URL>`
- **GitHub / Download:** `https://github.com/Sourojitbanerjee/WatchmanAI`

## Description

AI coding tools and automation agents read untrusted web pages, call MCP tools, and touch your local files. One bad prompt or hidden archive can leak API keys or hit private cloud metadata.

WatchmanAI is a small Go binary you put between Claude Code, Cursor, VS Code, Windsurf, MCP servers, or Python agents and the internet. It blocks leaked secrets, SSRF attempts, and risky tool calls before they leave your machine, unpacks hidden zip/gzip/tar payloads, and records tamper-evident receipts you can verify offline with no cloud account.

Every feature ships under Apache-2.0 with zero paid tier:

- `watchman wrap -- claude` with opt-in Landlock/seccomp (Linux) or Seatbelt (macOS)
- Bidirectional MCP inspection (stdio, HTTP/SSE, WebSocket) and A2A checks
- Hybrid post-quantum signing (`Ed25519` + pure-Go `SLH-DSA-SHAKE-128f`) and RFC 9162 Merkle logs
- 37/37 offline attack vectors blocked, 0/13 false positives, 14 µs median scan latency
- Clear docs covering open limits (R-01 default `inherit`, R-02 TLS MITM off, ACVP validation pending)

## Maker Comment

Hey everyone — I built WatchmanAI because I wanted a simple, auditable firewall I could drop in front of Claude Code, Cursor, and MCP servers without signing up for a SaaS dashboard or worrying about restrictive licenses.

A few honest notes up front:
- By default, child processes still share your host network unless you turn on OS isolation (`sandbox.network_mode: deny`, Landlock/seccomp, or Seatbelt).
- HTTPS CONNECT tunnels stay opaque unless you opt into TLS interception.
- The pure-Go SLH-DSA-SHAKE-128f code passes our round-trip and tamper tests, but it has not gone through external NIST ACVP validation or a third-party security audit yet.

Feedback, bug reports, and security issues are welcome on GitHub.

## Asset Checklist

- Thumbnail (240x240): render from `website/public/favicon.svg`
- Gallery slide 1 (1270x760): hero split-window capture or `website/public/og-watchmanai.jpg` (`1344x756`)
- Gallery slide 2: `ProductUnveil` fully hydrated ledger & inspector view
- Gallery slide 3: terminal capture of `watchman wrap -- claude` and offline receipt verification

## Post-Launch Badge

Do not add a Product Hunt score or upvote badge before the listing is live. Once Product Hunt gives you your real launch slug and post ID, drop the official `api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=<POST_ID>&theme=dark` image link into the README or footer (keeping `img-src` in `website/vercel.json` updated to allow `https://api.producthunt.com` if rendered on the website).
