import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, BookOpen } from 'lucide-react';
import { DOC_GROUPS, QUICK_START_COMMANDS } from '../../data/documentation';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { CodeBlock, SectionShell } from '../ui';
import styles from './DocsSection.module.css';

const TERMINAL_TABS = [
  {
    id: 'build',
    label: 'Install & wrap',
    title: 'Install v0.2.0 and wrap an agent',
    code: QUICK_START_COMMANDS,
  },
  {
    id: 'demo',
    label: 'PQ & Merkle',
    title: 'Hybrid post-quantum signing and Merkle proofs',
    code: `# Generate hybrid Ed25519 + SLH-DSA-SHAKE-128f keypair
watchman pq keygen-sig --priv-out pq.priv --pub-out pq.pub

# Dual-sign an artifact (SHA-256 || SHA3-256)
watchman pq sign release.tar.gz --key pq.priv --context release -o release.sig.json
watchman pq verify release.tar.gz --sig release.sig.json --pub pq.pub

# Build and verify an RFC 9162 Signed Tree Head
watchman evidence merkle build ./evidence --pq-key pq.priv -o sth.json`,
  },
  {
    id: 'verify',
    label: 'Verify evidence',
    title: 'Offline receipt v2, DSSE v1, and live console',
    code: `# Verify hash chain and Ed25519 signatures offline
watchman evidence verify ./evidence \\
  --pub receipt.pub \\
  --require-signature \\
  --strict-permissions

# Generate a self-contained HTML report or launch live read-only console
watchman evidence report ./evidence -o report.html
watchman evidence serve ./evidence --listen 127.0.0.1:8891`,
  },
] as const;

const BLOB_BASE = 'https://github.com/Sourojitbanerjee/WatchmanAI/blob/main';

const EMBEDDED_DOCS = [
  {
    id: 'architecture',
    path: 'docs/architecture.md',
    title: 'Architecture overview',
    summary:
      'Watchman separates detection, transport mediation, deterministic policy enforcement, containment, and cryptographic evidence into distinct Go packages under internal/.',
    bullets: [
      'Detection pipeline: normalize.URLInput → allow/blocklist → SSRF literal floor → DLP/canary/entropy → DNS resolution & DialScanSnapshot IP pinning.',
      'Phase 16 runtime: explicit X-Watchman-Inspection-Scope headers, ConnRegistry stream teardown, and opt-in sandbox.network_mode: deny.',
      'Phase 23 evidence: Receipt schema v2 (legacy v1 verifiable), lifetime-exclusive flock/LockFileEx lock, and superseding correction receipts.',
    ],
    snippetTitle: 'Core request path',
    snippetLang: 'plain' as const,
    snippet: `Agent / tool
  -> [HTTP / WS / MCP / stdio]
  -> Scanner (SSRF, DLP, injection)
  -> Decision (ALLOW | WARN | BLOCK |
               REQUIRE_APPROVAL |
               CONTAIN | KILL_SWITCH)
  -> Receipt v2 (Ed25519 chain)`,
    href: `${BLOB_BASE}/docs/architecture.md`,
  },
  {
    id: 'security-model',
    path: 'docs/security-model.md',
    title: 'Trust boundaries & safety floor',
    summary:
      'Security claims apply only to traffic routed through Watchman’s listeners, bridges, or stdio pipes. Core safety denials cannot be turned off by ordinary configuration.',
    bullets: [
      'Immutable safety floor: cloud metadata SSRF, DNS rebinding, malformed framing, core DLP, and core prompt-injection checks stay on even if enforce: false.',
      'Default sandbox.network_mode: inherit keeps backward compatibility; opt-in deny enforces macOS Seatbelt (deny network*) or Linux CLONE_NEWNET.',
      'Opaque CONNECT tunnels never decrypt or inspect payload bytes unless TLS interception is enabled with a trusted local CA.',
    ],
    snippetTitle: 'Invariant precedence order',
    snippetLang: 'plain' as const,
    snippet: `KILL_SWITCH (1) > CONTAIN (2) > BLOCK (3) > REQUIRE_APPROVAL (4) > WARN (5) > ALLOW (6)`,
    href: `${BLOB_BASE}/docs/security-model.md`,
  },
  {
    id: 'evidence-format',
    path: 'docs/evidence-format.md',
    title: 'Receipt schema v2 & flight recorder',
    summary:
      'Appends redacted JSON receipts into hash-chained JSONL segments signed with Ed25519 keys scoped strictly to purpose receipt-signing.',
    bullets: [
      'Domain-separated v2 prefixes: watchman-receipt-core-v2 and watchman-receipt-sig-v2 (legacy v1 prefixes remain supported by the verifier).',
      'Structured evidence_metadata v1 records fail-closed remote delivery failure corrections superseding initially allowed records.',
      'Single writer authority uses OS file locking (flock / LockFileEx); recorder.lease is diagnostic_only.',
    ],
    snippetTitle: 'Verify offline with pinned key',
    snippetLang: 'shell' as const,
    snippet: `watchman evidence verify ./evidence --pub receipt.pub --require-signature --strict-permissions`,
    href: `${BLOB_BASE}/docs/evidence-format.md`,
  },
  {
    id: 'known-limitations',
    path: 'docs/known-limitations.md',
    title: 'Known limitations & open items',
    summary:
      'Documented boundaries worth reading before deploying Watchman alongside untrusted agents or production workloads.',
    bullets: [
      'R-01 / R-02 remain open under default inherit / opaque CONNECT settings (enable network_mode: deny, Landlock/seccomp, or TLS interception).',
      'T-14 (native Windows Job Object, ACL, and symlink runtime checks) remains pending a Windows runner.',
      'Pure-Go SLH-DSA-SHAKE-128f has automated round-trip/tamper tests; run external NIST ACVP validation before claiming formal FIPS 205 certification.',
    ],
    snippetTitle: 'Check platform isolation capabilities',
    snippetLang: 'shell' as const,
    snippet: `./watchman sandbox probe`,
    href: `${BLOB_BASE}/docs/known-limitations.md`,
  },
] as const;

export function DocsSection() {
  const [activeTabId, setActiveTabId] = useState<(typeof TERMINAL_TABS)[number]['id']>('build');
  const [activeDocId, setActiveDocId] = useState<(typeof EMBEDDED_DOCS)[number]['id']>('architecture');
  const layoutRef = useRef<HTMLDivElement>(null);
  const readerRef = useRef<HTMLDivElement>(null);

  const activeTab =
    TERMINAL_TABS.find((t) => t.id === activeTabId) ?? TERMINAL_TABS[0];
  const activeDoc =
    EMBEDDED_DOCS.find((d) => d.id === activeDocId) ?? EMBEDDED_DOCS[0];

  useEffect(() => {
    const layoutEl = layoutRef.current;
    const readerEl = readerRef.current;
    if (!layoutEl || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const commandEl = layoutEl.querySelector<HTMLElement>('[data-docs-command]');
      const groups = layoutEl.querySelectorAll<HTMLElement>('[data-docs-group]');

      if (commandEl) {
        gsap.from(commandEl, {
          y: 22,
          opacity: 0,
          duration: 0.72,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: layoutEl,
            start: 'top 94%',
            once: true,
          },
        });
      }

      if (groups.length > 0) {
        gsap.from(groups, {
          y: 18,
          opacity: 0,
          duration: 0.65,
          stagger: 0.08,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: layoutEl,
            start: 'top 94%',
            once: true,
          },
        });
      }

      if (readerEl) {
        gsap.from(readerEl, {
          y: 28,
          scale: 0.988,
          opacity: 0,
          duration: 0.8,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: readerEl,
            start: 'top 94%',
            once: true,
          },
        });
      }
    });

    return () => ctx.revert();
  }, []);

  return (
    <SectionShell
      id="docs"
      headingId="docs-heading"
      eyebrow="Install & docs"
      title="Running on your machine"
      mutedTitle="in under a minute."
      lead="Install WatchmanAI v0.2.0 via Go 1.26+, release archives, Docker, or Helm. Preview core architecture docs below or jump straight to GitHub."
      surface="paper"
      ruleTop
      showSeam
    >
      <div ref={layoutRef} className={`grid-12 ${styles.layout}`}>
        <div data-docs-command="" className={styles.commandCol}>
          <div className={styles.terminalTabs} role="tablist" aria-label="Quickstart commands">
            {TERMINAL_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={tab.id === activeTab.id}
                className={cn(
                  styles.termTab,
                  tab.id === activeTab.id && styles.termTabActive,
                )}
                onClick={() => setActiveTabId(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <CodeBlock
            code={activeTab.code}
            title={activeTab.title}
            language="shell"
            lineNumbers
            note="v0.2.0 ships signed cross-platform archives (macOS, Linux, Windows), CycloneDX 1.6 SBOMs, Helm chart, and non-root OCI container."
          />

          <p className={styles.caveat}>
            Starting the proxy alone does not capture traffic from other programs on your host. Point each agent at Watchman’s listen address, or pair it with OS firewall rules / Kubernetes NetworkPolicy.
          </p>
        </div>

        <div className={styles.directoryCol}>
          {DOC_GROUPS.map((group) => (
            <div key={group.title} data-docs-group="" className={styles.group}>
              <h3 className={styles.groupTitle}>{group.title}</h3>
              <ul className={styles.linkList}>
                {group.links.map((item) => (
                  <li key={item.href} className={styles.linkRow}>
                    <a
                      href={item.href}
                      className={styles.docLink}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <span className={styles.linkMeta}>
                        <span className={styles.linkLabel}>{item.label}</span>
                        <span className={styles.linkDetail}>{item.detail}</span>
                      </span>
                      <ArrowUpRight
                        size={14}
                        strokeWidth={1.5}
                        className={styles.arrow}
                        aria-hidden="true"
                      />
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>

      {/* Sleek Framer-minimal watchman://docs/ embedded reader */}
      <div ref={readerRef} className={styles.readerFrame}>
        <div className={styles.readerChrome}>
          <div className={styles.readerAddress}>
            <BookOpen size={13} strokeWidth={1.5} className={styles.readerIcon} aria-hidden="true" />
            <span className={styles.readerScheme}>watchman://docs/</span>
            <code className={styles.readerPath}>{activeDoc.path.replace('docs/', '')}</code>
          </div>
          <a
            href={activeDoc.href}
            className={styles.readerExt}
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>Open markdown on GitHub</span>
            <ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />
          </a>
        </div>

        <div className={styles.readerTabs} role="tablist" aria-label="Embedded documentation files">
          {EMBEDDED_DOCS.map((doc) => (
            <button
              key={doc.id}
              type="button"
              role="tab"
              aria-selected={doc.id === activeDoc.id}
              className={cn(
                styles.readerTab,
                doc.id === activeDoc.id && styles.readerTabActive,
              )}
              onClick={() => setActiveDocId(doc.id)}
            >
              {doc.path.replace('docs/', '')}
            </button>
          ))}
        </div>

        <div className={styles.readerBody} role="tabpanel">
          <div className={styles.readerCopy}>
            <h3 className={styles.readerTitle}>{activeDoc.title}</h3>
            <p className={styles.readerSummary}>{activeDoc.summary}</p>
            <ul className={styles.readerBullets}>
              {activeDoc.bullets.map((b) => (
                <li key={b}>{b}</li>
              ))}
            </ul>
          </div>
          <div className={styles.readerSnippet}>
            <CodeBlock
              code={activeDoc.snippet}
              title={activeDoc.snippetTitle}
              language={activeDoc.snippetLang}
            />
          </div>
        </div>
      </div>
    </SectionShell>
  );
}
