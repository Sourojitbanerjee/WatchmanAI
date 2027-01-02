import { useEffect, useRef, useState } from 'react';
import { ArrowRight, ArrowUpRight, ChevronDown, Minus, Plus } from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';
import { isAnalyticsEnabled } from '../lib/analytics';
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
      <div className="wm-dither" aria-hidden="true" />
      <div className="wm-wrap wm-horizon-inner">
        <span className="wm-kicker">Post-quantum security &amp; honest boundaries</span>
        <h2 id="security-h" className="wm-horizon-title">
          Built to last. Honest about every limit.
        </h2>
        <p className="wm-horizon-lead">
          Hybrid post-quantum crypto on Go 1.26 standard library primitives—plus a 27-path egress registry showing what is enforced, partial, unprotected, or unsupported.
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
          <span style={{ flex: 18, background: '#f5f5f5' }} />
          <span style={{ flex: 3, background: '#8c8c94' }} />
          <span style={{ flex: 3, background: '#4a4a50' }} />
          <span style={{ flex: 3, background: '#26262a' }} />
        </div>

        <div className="wm-cov-row">
          <div className="wm-cov-legend">
            <span style={{ color: '#f5f5f5' }}>18 enforced</span>
            <span style={{ color: '#a3a3a3' }}>3 partial</span>
            <span style={{ color: '#737373' }}>3 unprotected</span>
            <span style={{ color: '#525252' }}>3 unsupported</span>
          </div>
          <button
            type="button"
            className="wm-btn wm-btn-sm wm-btn-ghost"
            aria-expanded={showExceptions}
            onClick={() => setShowExceptions((v) => !v)}
          >
            <span>{showExceptions ? 'Hide 9 exceptions' : 'Inspect 9 exceptions'}</span>
            <ChevronDown
              size={14}
              strokeWidth={1.8}
              style={{ transform: showExceptions ? 'rotate(180deg)' : 'none', transition: 'transform 160ms ease' }}
            />
          </button>
        </div>

        {showExceptions && (
          <div className="wm-exc-list">
            {EXCEPTION_PATHS.map((p) => {
              const statusTone = p.status === 'UNPROTECTED' ? 'is-high' : p.status === 'PARTIAL' ? 'is-mid' : 'is-low';
              return (
                <div key={p.id} className="wm-exc-item">
                  <span className="wm-exc-id">{p.id}</span>
                  <span className={`wm-exc-status ${statusTone}`}>
                    <span className="wm-exc-dot" aria-hidden="true" />
                    {p.status.charAt(0) + p.status.slice(1).toLowerCase()}
                  </span>
                  <p className="wm-exc-note">{p.note}</p>
                </div>
              );
            })}
          </div>
        )}

        <p className="wm-horizon-note">
          Open boundaries: default network_mode is inherit (R-01) and TLS MITM is off (R-02). Pure-Go SLH-DSA-SHAKE-128f has round-trip and tamper tests; external NIST ACVP validation and third-party audit are still pending.
        </p>

        <div className="wm-spec-row">
          {[
            { label: 'product-facts.json', href: '/.well-known/product-facts.json' },
            { label: 'llms.txt', href: '/llms.txt' },
            { label: 'receipt-v2.schema.json', href: '/schemas/action-receipt-v2.schema.json' },
            { label: 'dsse-envelope-v1.schema.json', href: '/schemas/dsse-envelope-v1.schema.json' },
          ].map((s) => (
            <a key={s.href} href={s.href} className="wm-sp">
              {s.label} <ArrowUpRight size={12} strokeWidth={1.7} />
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
        <div id="docs" className="wm-faq-head">
          <span className="wm-kicker">Questions &amp; docs</span>
          <h2 id="faq-h" className="wm-faq-h">
            Straight answers before you install.
          </h2>
          <p className="wm-faq-lead">
            Browse the technical docs or download WatchmanAI v0.2.0 directly from GitHub.
          </p>

          <div className="wm-hair-list">
            {DOC_LINKS.map((doc) => (
              <a key={doc.href} href={doc.href} target="_blank" rel="noopener noreferrer" className="wm-hair-link">
                <div>
                  {doc.label}
                  <span>{doc.desc}</span>
                </div>
                <ArrowUpRight size={16} strokeWidth={1.6} aria-hidden="true" />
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
                      <Minus size={16} strokeWidth={1.8} aria-hidden="true" />
                    ) : (
                      <Plus size={16} strokeWidth={1.8} aria-hidden="true" />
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
      <div className="wm-dither" aria-hidden="true" />
      <div className="wm-wrap wm-cta-inner">
        <WatchmanMark size={40} tone="dark" />
        <h2 id="cta-h">Make every AI agent safe by default.</h2>
        <p>Free under Apache-2.0. Ready for Claude Code, Cursor, MCP servers, and Python agents today.</p>
        <div className="wm-hero-cta">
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
  const innerRef = useRef<HTMLDivElement>(null);

  // Subtle curtain parallax as <main> lifts away to reveal the sticky footer
  useEffect(() => {
    const inner = innerRef.current;
    if (!inner) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    let raf = 0;
    const update = () => {
      raf = 0;
      const isSticky = window.matchMedia('(min-width: 48rem) and (min-height: 640px)').matches;
      if (!isSticky) {
        inner.style.transform = '';
        inner.style.opacity = '';
        return;
      }
      const main = document.getElementById('main-content');
      if (!main) return;
      const footH = Math.max(1, inner.offsetHeight + 96);
      const revealed = Math.max(0, Math.min(1, (window.innerHeight - main.getBoundingClientRect().bottom) / footH));
      const y = (1 - revealed) * -24;
      const op = 0.45 + revealed * 0.55;
      inner.style.transform = revealed >= 0.995 ? 'translate3d(0,0,0)' : `translate3d(0,${y.toFixed(2)}px,0)`;
      inner.style.opacity = op.toFixed(3);
    };

    const onScroll = () => {
      if (raf) return;
      raf = window.requestAnimationFrame(update);
    };

    update();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      if (raf) window.cancelAnimationFrame(raf);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, []);

  return (
    <footer className="wm-footer wm-footer-reveal" aria-label="Site footer">
      <div className="wm-footer-glow" aria-hidden="true" />
      <div ref={innerRef} className="wm-wrap wm-footer-inner">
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
              <WatchmanMark size={24} tone="dark" />
              <span>WatchmanAI</span>
            </a>
            <p className="wm-footer-copy">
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

        <svg
          className="wm-footer-wordmark"
          viewBox="0 0 1200 176"
          aria-hidden="true"
          preserveAspectRatio="xMidYMax meet"
        >
          <defs>
            <linearGradient id="wm-foot-wm-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="rgba(255,255,255,0.11)" />
              <stop offset="100%" stopColor="rgba(255,255,255,0.015)" />
            </linearGradient>
          </defs>
          <text
            x="600"
            y="148"
            textAnchor="middle"
            fill="url(#wm-foot-wm-grad)"
            fontFamily="-apple-system, BlinkMacSystemFont, Inter Variable, Satoshi, system-ui, sans-serif"
            fontWeight="600"
            fontSize="164"
            letterSpacing="-8"
          >
            WatchmanAI
          </text>
        </svg>

        <div className="wm-footer-base">
          <span>© 2026 Sourojit Banerjee · Apache-2.0</span>
          <span>{isAnalyticsEnabled() ? 'Static site · privacy-first analytics' : 'Static site · no tracking enabled'}</span>
        </div>
      </div>
    </footer>
  );
}
