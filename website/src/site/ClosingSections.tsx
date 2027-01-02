import { useState } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  FileCode2,
  GitBranch,
  KeyRound,
  Minus,
  Plus,
  ShieldCheck,
} from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';
import { smoothScrollToAnchor } from '../lib/gsapEngine';
import { DOC_LINKS, EXCEPTION_PATHS, FAQ_ITEMS, RELEASE_URL, REPO_URL } from './data';

export function SecurityBand() {
  const [showExceptions, setShowExceptions] = useState(false);

  return (
    <section id="security" className="wm-security-band" aria-labelledby="security-heading">
      <div className="wm-security-glow" aria-hidden="true" />
      <div className="wm-wrap wm-security-inner">
        <span className="wm-eyebrow wm-eyebrow-dark">Post-quantum security &amp; honesty</span>
        <h2 id="security-heading" className="wm-h2" style={{ color: '#ffffff', marginTop: '12px' }}>
          Built for decades. Transparent about limits.
        </h2>
        <p className="wm-lead wm-lead-dark" style={{ marginTop: '12px' }}>
          WatchmanAI ships hybrid post-quantum cryptography on Go 1.26 stdlib primitives—and openly documents every network path and unverified boundary.
        </p>

        <div className="wm-sec-grid">
          <article className="wm-sec-card">
            <KeyRound size={18} strokeWidth={1.6} aria-hidden="true" />
            <h3>Hybrid KEM sealing</h3>
            <p>RFC 9180 HPKE combining ML-KEM-768+X25519 and ML-KEM-1024+P-384 to protect archived evidence.</p>
          </article>
          <article className="wm-sec-card">
            <ShieldCheck size={18} strokeWidth={1.6} aria-hidden="true" />
            <h3>Dual PQ signatures</h3>
            <p>Strict AND of Ed25519 and pure-Go FIPS 205 SLH-DSA-SHAKE-128f over SHA-256 || SHA3-256.</p>
          </article>
          <article className="wm-sec-card">
            <GitBranch size={18} strokeWidth={1.6} aria-hidden="true" />
            <h3>Merkle &amp; WASM verifier</h3>
            <p>RFC 9162 inclusion and consistency proofs verifiable offline in CLI or WebAssembly.</p>
          </article>
          <article className="wm-sec-card">
            <FileCode2 size={18} strokeWidth={1.6} aria-hidden="true" />
            <h3>Signed release artifacts</h3>
            <p>CycloneDX 1.6 SBOMs, SHA-256 checksums, Helm chart, and non-root distroless image.</p>
          </article>
        </div>

        <div className="wm-coverage-panel">
          <div className="wm-coverage-top">
            <div>
              <h3 style={{ fontSize: '18px', color: '#ffffff' }}>Egress path registry (27 paths mapped)</h3>
              <p style={{ fontSize: '13.5px', color: 'var(--d-muted)', marginTop: '4px' }}>
                Default network_mode is inherit (R-01) and TLS MITM is off (R-02). SLH-DSA-SHAKE-128f awaits external NIST ACVP validation.
              </p>
            </div>
            <button
              type="button"
              className="wm-btn wm-btn-sm wm-btn-glass"
              onClick={() => setShowExceptions((v) => !v)}
              aria-expanded={showExceptions}
            >
              <span>{showExceptions ? 'Hide 9 exceptions' : 'Inspect 9 exceptions'}</span>
              <ChevronDown
                size={14}
                strokeWidth={1.8}
                style={{
                  transform: showExceptions ? 'rotate(180deg)' : 'none',
                  transition: 'transform 160ms ease',
                }}
              />
            </button>
          </div>

          <div className="wm-coverage-bar" aria-hidden="true">
            <span className="wm-cov-seg enforced" />
            <span className="wm-cov-seg partial" />
            <span className="wm-cov-seg unprotected" />
            <span className="wm-cov-seg unsupported" />
          </div>

          <div className="wm-coverage-legend">
            <span><i style={{ background: 'var(--ok-bright)' }} />18 enforced</span>
            <span><i style={{ background: 'var(--warn-bright)' }} />3 partial</span>
            <span><i style={{ background: 'var(--bad-bright)' }} />3 unprotected</span>
            <span><i style={{ background: '#525866' }} />3 unsupported</span>
          </div>

          {showExceptions && (
            <div className="wm-boundary-table">
              {EXCEPTION_PATHS.map((p) => (
                <div key={p.id} className="wm-boundary-item">
                  <code>{p.id} · {p.status}</code>
                  <p>{p.note}</p>
                </div>
              ))}
            </div>
          )}

          <div className="wm-spec-links">
            <a className="wm-spec-link" href="/.well-known/product-facts.json">
              product-facts.json <ArrowUpRight size={12} />
            </a>
            <a className="wm-spec-link" href="/llms.txt">
              llms.txt <ArrowUpRight size={12} />
            </a>
            <a className="wm-spec-link" href="/schemas/action-receipt-v2.schema.json">
              receipt-v2.schema.json <ArrowUpRight size={12} />
            </a>
            <a className="wm-spec-link" href="/schemas/dsse-envelope-v1.schema.json">
              dsse-envelope-v1.schema.json <ArrowUpRight size={12} />
            </a>
          </div>
        </div>
      </div>
    </section>
  );
}

export function FaqAndDocs() {
  const [openId, setOpenId] = useState<string | null>(FAQ_ITEMS[0].id);

  return (
    <section id="faq" className="wm-faq-band" aria-labelledby="faq-heading">
      <div className="wm-wrap wm-faq-grid">
        <div id="install">
          <span className="wm-eyebrow">Questions &amp; docs</span>
          <h2 id="faq-heading" className="wm-h2" style={{ marginTop: '12px' }}>
            Straight answers before you install.
          </h2>
          <p className="wm-lead" style={{ marginTop: '12px' }}>
            Read the architecture specs or download WatchmanAI v0.2.0 directly from GitHub.
          </p>

          <div className="wm-doc-list">
            {DOC_LINKS.map((doc) => (
              <a
                key={doc.href}
                href={doc.href}
                target="_blank"
                rel="noopener noreferrer"
                className="wm-doc-link"
              >
                <div>
                  {doc.label}
                  <span>{doc.desc}</span>
                </div>
                <ArrowUpRight size={15} strokeWidth={1.7} aria-hidden="true" />
              </a>
            ))}
          </div>
        </div>

        <div className="wm-faq-list">
          {FAQ_ITEMS.map((item) => {
            const isOpen = openId === item.id;
            const panelId = `faq-panel-${item.id}`;
            const triggerId = `faq-btn-${item.id}`;
            return (
              <div key={item.id} className={`wm-faq-item${isOpen ? ' is-open' : ''}`}>
                <h3>
                  <button
                    id={triggerId}
                    type="button"
                    className="wm-faq-trigger"
                    aria-expanded={isOpen}
                    aria-controls={panelId}
                    onClick={() => setOpenId(isOpen ? null : item.id)}
                  >
                    <span>{item.question}</span>
                    {isOpen ? (
                      <Minus size={16} strokeWidth={1.8} aria-hidden="true" />
                    ) : (
                      <Plus size={16} strokeWidth={1.8} aria-hidden="true" />
                    )}
                  </button>
                </h3>
                {isOpen && (
                  <section id={panelId} aria-labelledby={triggerId} className="wm-faq-answer">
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
    <section id="get-started" className="wm-cta-band" aria-labelledby="cta-heading">
      <div className="wm-cta-glow" aria-hidden="true" />
      <div className="wm-wrap wm-cta-inner">
        <WatchmanMark size={40} tone="dark" />
        <h2 id="cta-heading">Make every AI agent safe by default.</h2>
        <p>
          Free, open source under Apache-2.0, and ready to run in front of Claude Code, Cursor, MCP servers, or your own agents today.
        </p>
        <div className="wm-hero-ctas" style={{ marginTop: '8px' }}>
          <a
            href={RELEASE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="wm-btn wm-btn-blue"
          >
            <span>Download v0.2.0</span>
            <ArrowRight size={15} strokeWidth={1.8} aria-hidden="true" />
          </a>
          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="wm-btn wm-btn-glass"
          >
            View on GitHub
          </a>
          <button type="button" className="wm-btn wm-btn-glass" onClick={onOpenConsole}>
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
        <div className="wm-footer-grid">
          <div>
            <a
              href="#top"
              className="wm-nav-brand"
              style={{ color: '#ffffff', paddingInline: 0 }}
              onClick={(e) => {
                e.preventDefault();
                smoothScrollToAnchor('top');
              }}
            >
              <WatchmanMark size={24} tone="dark" />
              <span>WatchmanAI</span>
            </a>
            <p style={{ marginTop: '12px', fontSize: '13.5px', lineHeight: 1.6, maxWidth: '34ch' }}>
              Open-source Apache-2.0 AI agent firewall in Go 1.26. Project-authored reviews only; no independent third-party audit yet.
            </p>
          </div>

          <div className="wm-footer-col">
            <h3>Product</h3>
            <ul>
              <li><a href="#product" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('product'); }}>Overview</a></li>
              <li><a href="#workflows" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('workflows'); }}>Workflows</a></li>
              <li><a href="#features" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('features'); }}>Features</a></li>
              <li><a href="#/console" onClick={(e) => { e.preventDefault(); onOpenConsole(); }}>Live Console</a></li>
            </ul>
          </div>

          <div className="wm-footer-col">
            <h3>Security</h3>
            <ul>
              <li><a href="#security" onClick={(e) => { e.preventDefault(); smoothScrollToAnchor('security'); }}>Post-quantum crypto</a></li>
              <li><a href="/.well-known/product-facts.json">product-facts.json</a></li>
              <li><a href="/llms.txt">llms.txt</a></li>
              <li><a href="/schemas/action-receipt-v2.schema.json">Receipt v2 Schema</a></li>
            </ul>
          </div>

          <div className="wm-footer-col">
            <h3>Repository</h3>
            <ul>
              <li><a href={REPO_URL} target="_blank" rel="noopener noreferrer">GitHub</a></li>
              <li><a href={RELEASE_URL} target="_blank" rel="noopener noreferrer">v0.2.0 Release</a></li>
              <li><a href={`${REPO_URL}/blob/main/LICENSE`} target="_blank" rel="noopener noreferrer">Apache-2.0 License</a></li>
              <li><a href={`${REPO_URL}/blob/main/SECURITY.md`} target="_blank" rel="noopener noreferrer">Security Policy</a></li>
            </ul>
          </div>
        </div>

        <div className="wm-footer-bottom">
          <span>© 2026 Sourojit Banerjee · Apache-2.0</span>
          <span>Static site · zero analytics or tracking</span>
        </div>
      </div>
    </footer>
  );
}
