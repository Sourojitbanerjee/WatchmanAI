import { useState } from 'react';
import { ArrowRight, ArrowUpRight, ChevronDown, Minus, Plus } from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';
import { smoothScrollToAnchor } from '../lib/gsapEngine';
import { DOC_LINKS, EXCEPTION_PATHS, FAQ_ITEMS, RELEASE_URL, REPO_URL } from './data';

const HORIZON_MARKERS = [
  'ML-KEM-1024 + P-384 HPKE',
  'Ed25519 + SLH-DSA-SHAKE-128f',
  'RFC 9162 dual-hash Merkle',
  'WASM offline verifier',
  'Landlock ABI v1–v4',
  'CycloneDX 1.6 SBOM',
] as const;

export function SecurityBand() {
  const [showExceptions, setShowExceptions] = useState(false);

  return (
    <section id="security" className="wm-horizon" aria-labelledby="security-h">
      <div className="wm-horizon-arc" aria-hidden="true" />
      <div className="wm-wrap wm-horizon-inner">
        <span className="wm-kicker">Post-quantum security &amp; honest boundaries</span>
        <h2
          id="security-h"
          style={{
            marginTop: '12px',
            fontSize: 'clamp(2rem, 4vw, 3.25rem)',
            lineHeight: 1.08,
            letterSpacing: '-0.038em',
            maxWidth: '20ch',
          }}
        >
          Built for decades. Transparent about every limit.
        </h2>
        <p style={{ marginTop: '12px', fontSize: '15px', color: 'var(--tx-cnt)', maxWidth: '58ch' }}>
          Hybrid post-quantum cryptography on Go 1.26 stdlib primitives—paired with a full 27-path egress registry documenting what is enforced, partial, unprotected, or unsupported.
        </p>

        <div className="wm-fw-pills" aria-label="Cryptographic and confinement guarantees">
          {HORIZON_MARKERS.map((label) => (
            <span key={label} className="wm-fw-marker">
              <span className="wm-fw-dot" aria-hidden="true" />
              <span>{label}</span>
            </span>
          ))}
        </div>

        <div className="wm-cov-bar" aria-hidden="true">
          <span style={{ flex: 18, background: '#f5f5f7' }} />
          <span style={{ flex: 3, background: '#8e8e96' }} />
          <span style={{ flex: 3, background: '#4a4a52' }} />
          <span style={{ flex: 3, background: '#26262b' }} />
        </div>

        <div className="wm-cov-row">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px' }}>
            <span style={{ color: '#f5f5f7' }}>18 enforced</span>
            <span style={{ color: '#a8a8b2' }}>3 partial</span>
            <span style={{ color: '#7a7a82' }}>3 unprotected</span>
            <span style={{ color: '#5c5c64' }}>3 unsupported</span>
          </div>
          <button
            type="button"
            className="wm-btn wm-btn-sm wm-btn-ghost"
            aria-expanded={showExceptions}
            onClick={() => setShowExceptions((v) => !v)}
          >
            <span>{showExceptions ? 'Hide 9 exceptions' : 'Inspect 9 exceptions'}</span>
            <ChevronDown
              size={13}
              strokeWidth={1.8}
              style={{ transform: showExceptions ? 'rotate(180deg)' : 'none', transition: 'transform 160ms ease' }}
            />
          </button>
        </div>

        {showExceptions && (
          <div className="wm-exc-list">
            {EXCEPTION_PATHS.map((p) => (
              <div key={p.id} className="wm-exc-item">
                <code>{p.id}</code>
                <span className={`wm-sp ${p.status === 'UNPROTECTED' ? 'solid' : p.status === 'PARTIAL' ? 'ring' : 'quiet'}`}>
                  {p.status.charAt(0) + p.status.slice(1).toLowerCase()}
                </span>
                <p>{p.note}</p>
              </div>
            ))}
          </div>
        )}

        <p style={{ marginTop: '18px', fontSize: '12.5px', color: 'var(--tx-mu)', maxWidth: '68ch' }}>
          Open boundaries: default network_mode is inherit (R-01) and TLS MITM is off (R-02). Pure-Go SLH-DSA-SHAKE-128f has round-trip and tamper tests; external NIST ACVP validation and third-party audit are still pending.
        </p>

        <div style={{ marginTop: '20px', display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
          {[
            { label: 'product-facts.json', href: '/.well-known/product-facts.json' },
            { label: 'llms.txt', href: '/llms.txt' },
            { label: 'receipt-v2.schema.json', href: '/schemas/action-receipt-v2.schema.json' },
            { label: 'dsse-envelope-v1.schema.json', href: '/schemas/dsse-envelope-v1.schema.json' },
          ].map((s) => (
            <a key={s.href} href={s.href} className="wm-sp" style={{ textDecoration: 'none' }}>
              {s.label} <ArrowUpRight size={11} strokeWidth={1.7} />
            </a>
          ))}
        </div>
      </div>
    </section>
  );
}

export function FaqAndDocs() {
  const [openId, setOpenId] = useState<string | null>(FAQ_ITEMS[0].id);

  return (
    <section id="faq" className="wm-faq-band" aria-labelledby="faq-h">
      <div className="wm-wrap wm-faq-grid">
        <div id="install">
          <span className="wm-kicker">Questions &amp; docs</span>
          <h2 id="faq-h" style={{ marginTop: '10px', fontSize: 'clamp(1.85rem, 3.2vw, 2.65rem)', lineHeight: 1.1, letterSpacing: '-0.035em' }}>
            Straight answers before you install.
          </h2>
          <p style={{ marginTop: '10px', fontSize: '14.5px', color: 'var(--tx-cnt)' }}>
            Browse the technical docs or download WatchmanAI v0.2.0 directly from GitHub.
          </p>

          <div className="wm-hair-list" style={{ marginTop: '24px' }}>
            {DOC_LINKS.map((doc) => (
              <a key={doc.href} href={doc.href} target="_blank" rel="noopener noreferrer" className="wm-hair-link">
                <div>
                  {doc.label}
                  <span>{doc.desc}</span>
                </div>
                <ArrowUpRight size={14} strokeWidth={1.7} aria-hidden="true" />
              </a>
            ))}
          </div>
        </div>

        <div className="wm-hair-list">
          {FAQ_ITEMS.map((item) => {
            const isOpen = openId === item.id;
            const panelId = `faq-panel-${item.id}`;
            const triggerId = `faq-btn-${item.id}`;
            return (
              <div key={item.id} className="wm-faq-q">
                <h3>
                  <button
                    id={triggerId}
                    type="button"
                    className="wm-faq-btn"
                    aria-expanded={isOpen}
                    aria-controls={panelId}
                    onClick={() => setOpenId(isOpen ? null : item.id)}
                  >
                    <span>{item.question}</span>
                    {isOpen ? (
                      <Minus size={15} strokeWidth={1.8} aria-hidden="true" />
                    ) : (
                      <Plus size={15} strokeWidth={1.8} aria-hidden="true" />
                    )}
                  </button>
                </h3>
                {isOpen && (
                  <section id={panelId} aria-labelledby={triggerId} className="wm-faq-ans">
                    <p>{item.answer}</p>
                  </section>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

export function ClosingCta({ onOpenConsole }: { onOpenConsole: () => void }) {
  return (
    <section id="get-started" className="wm-cta" aria-labelledby="cta-h">
      <div className="wm-cta-glow" aria-hidden="true" />
      <div className="wm-wrap wm-cta-inner">
        <WatchmanMark size={36} tone="dark" />
        <h2 id="cta-h">Make every AI agent safe by default.</h2>
        <p>Free under Apache-2.0. Ready for Claude Code, Cursor, MCP servers, and Python agents today.</p>
        <div className="wm-hero-cta" style={{ marginTop: '8px' }}>
          <a href={RELEASE_URL} target="_blank" rel="noopener noreferrer" className="wm-btn wm-btn-primary">
            <span>Download v0.2.0</span>
            <ArrowRight size={14} strokeWidth={1.8} aria-hidden="true" />
          </a>
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer" className="wm-btn wm-btn-ghost">
            View on GitHub
          </a>
          <button type="button" className="wm-btn wm-btn-ghost" onClick={onOpenConsole}>
            Open Console
          </button>
        </div>
      </div>
    </section>
  );
}

export function Footer({ onOpenConsole }: { onOpenConsole: () => void }) {
  return (
    <footer className="wm-footer">
      <div className="wm-wrap">
        <div className="wm-footer-cols">
          <div>
            <a
              href="#top"
              className="wm-nav-brand"
              onClick={(e) => {
                e.preventDefault();
                smoothScrollToAnchor('top');
              }}
            >
              <WatchmanMark size={22} tone="dark" />
              <span>WatchmanAI</span>
            </a>
            <p style={{ marginTop: '10px', fontSize: '12.8px', lineHeight: 1.6, maxWidth: '32ch' }}>
              Apache-2.0 AI agent firewall in Go 1.26. Project-authored reviews only; no independent third-party audit yet.
            </p>
          </div>
          <div>
            <h3>Product</h3>
            <ul>
              <li><a href="#product" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('product'); }}>Overview</a></li>
              <li><a href="#workflows" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('workflows'); }}>Workflows</a></li>
              <li><a href="#features" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('features'); }}>Features</a></li>
              <li><a href="#/console" onClick={(e) => { e.preventDefault(); onOpenConsole(); }}>Live Console</a></li>
            </ul>
          </div>
          <div>
            <h3>Security</h3>
            <ul>
              <li><a href="#security" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('security'); }}>Post-quantum crypto</a></li>
              <li><a href="/.well-known/product-facts.json">product-facts.json</a></li>
              <li><a href="/llms.txt">llms.txt</a></li>
              <li><a href="/schemas/action-receipt-v2.schema.json">Receipt v2 Schema</a></li>
            </ul>
          </div>
          <div>
            <h3>Repository</h3>
            <ul>
              <li><a href={REPO_URL} target="_blank" rel="noopener noreferrer">GitHub</a></li>
              <li><a href={RELEASE_URL} target="_blank" rel="noopener noreferrer">v0.2.0 Release</a></li>
              <li><a href={`${REPO_URL}/blob/main/LICENSE`} target="_blank" rel="noopener noreferrer">Apache-2.0 License</a></li>
              <li><a href={`${REPO_URL}/blob/main/SECURITY.md`} target="_blank" rel="noopener noreferrer">Security Policy</a></li>
            </ul>
          </div>
        </div>
        <div className="wm-footer-base">
          <span>© 2026 Sourojit Banerjee · Apache-2.0</span>
          <span>Static site · zero analytics or tracking</span>
        </div>
      </div>
    </footer>
  );
}
