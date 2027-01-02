import { useState } from 'react';
import { m, AnimatePresence } from 'motion/react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  Copy,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { useCopyToClipboard } from '../hooks/useCopyToClipboard';
import { smoothScrollToAnchor } from '../lib/gsapEngine';
import { RELEASE_URL, HERO_CASES, type HeroCase } from './data';

interface HeroProps {
  onOpenConsole: () => void;
}

const WRAP_CMD = 'watchman wrap --landlock --seccomp --workspace . -- claude';
const DEFAULT_HERO_CASE = HERO_CASES[0] as HeroCase;

export function Hero({ onOpenConsole }: HeroProps) {
  const [selectedId, setSelectedId] = useState<string>(DEFAULT_HERO_CASE.id);
  const { status, copy } = useCopyToClipboard();
  const active = HERO_CASES.find((c) => c.id === selectedId) ?? DEFAULT_HERO_CASE;
  const isBad = active.tone === 'bad';

  return (
    <section id="top" className="wm-hero" aria-labelledby="hero-title">
      <div className="wm-hero-light-stage" aria-hidden="true">
        <div className="wm-hero-orb-a" />
        <div className="wm-hero-orb-b" />
        <div className="wm-hero-grid" />
      </div>

      <div className="wm-wrap wm-hero-inner">
        <m.a
          href={RELEASE_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="wm-hero-pill"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
        >
          <span className="wm-hero-pill-dot" aria-hidden="true" />
          <span>v0.2.0 · Open-source Apache-2.0</span>
          <ArrowUpRight size={13} strokeWidth={1.7} aria-hidden="true" />
        </m.a>

        <m.h1
          id="hero-title"
          className="wm-hero-h1"
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, delay: 0.05, ease: [0.22, 1, 0.36, 1] }}
        >
          The firewall built for AI agents.
        </m.h1>

        <m.p
          className="wm-hero-sub"
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, delay: 0.12, ease: [0.22, 1, 0.36, 1] }}
        >
          WatchmanAI sits between Claude Code, Cursor, MCP servers, or Python agents and the internet—blocking leaked API keys, cloud SSRF, and malicious tools in microseconds.
        </m.p>

        <m.div
          className="wm-hero-ctas"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.18, ease: [0.22, 1, 0.36, 1] }}
        >
          <button
            type="button"
            className="wm-btn wm-btn-blue"
            onClick={() => smoothScrollToAnchor('install')}
          >
            <span>Install free</span>
            <ArrowRight size={15} strokeWidth={1.8} aria-hidden="true" />
          </button>
          <button type="button" className="wm-btn wm-btn-glass" onClick={onOpenConsole}>
            Open live Console
          </button>
        </m.div>

        <m.div
          className="wm-hero-cmd"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.24, ease: [0.22, 1, 0.36, 1] }}
        >
          <code>
            <span aria-hidden="true">$</span>
            {WRAP_CMD}
          </code>
          <button
            type="button"
            onClick={() => void copy(WRAP_CMD)}
            aria-label={status === 'copied' ? 'Copied command' : 'Copy wrap command'}
          >
            {status === 'copied' ? (
              <>
                <Check size={12} strokeWidth={2} aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy size={12} strokeWidth={1.8} aria-hidden="true" />
                <span>Copy</span>
              </>
            )}
          </button>
        </m.div>
      </div>

      {/* Product Workbench rising smoothly across the Midnight -> White seam */}
      <div className="wm-hero-floor">
        <div className="wm-wrap">
          <m.div
            className="wm-workbench"
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.7, delay: 0.28, ease: [0.22, 1, 0.36, 1] }}
          >
            <div className="wm-wb-chrome">
              <div className="wm-wb-dots" aria-hidden="true">
                <i />
                <i />
                <i />
              </div>
              <div className="wm-wb-title">watchman · local boundary preview (static fixtures)</div>
              <div className="wm-wb-status">
                <span>14 µs median · 37/37 blocked</span>
              </div>
            </div>

            <div className="wm-wb-body">
              <div className="wm-wb-rail" role="tablist" aria-label="Agent request scenarios">
                <span className="wm-wb-rail-label">Try an attack</span>
                {HERO_CASES.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={item.id === active.id}
                    className={`wm-wb-case${item.id === active.id ? ' is-active' : ''}`}
                    onClick={() => setSelectedId(item.id)}
                  >
                    <span className="wm-wb-case-left">
                      <span className={`wm-wb-dot ${item.tone}`} aria-hidden="true" />
                      <span>{item.label}</span>
                    </span>
                    <span className="wm-wb-tag">{item.shortTag}</span>
                  </button>
                ))}
              </div>

              <div className="wm-wb-main" role="tabpanel">
                <AnimatePresence mode="wait" initial={false}>
                  <m.div
                    key={active.id}
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -4 }}
                    transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                    style={{ display: 'flex', flexDirection: 'column', gap: '20px', flex: 1 }}
                  >
                    <div className="wm-wb-head">
                      <div>
                        <h3>{active.title}</h3>
                        <p>{active.summary}</p>
                      </div>
                      <span className={`wm-badge ${active.tone}`}>
                        {isBad ? (
                          <ShieldX size={13} strokeWidth={1.8} aria-hidden="true" />
                        ) : (
                          <ShieldCheck size={13} strokeWidth={1.8} aria-hidden="true" />
                        )}
                        <span>{active.verdict}</span>
                      </span>
                    </div>

                    <div className="wm-flow-strip">
                      <div className="wm-flow-node">
                        <div className="wm-flow-k">01 · Agent request</div>
                        <div className="wm-flow-v">{active.source}</div>
                      </div>
                      <div className="wm-flow-arrow" aria-hidden="true">
                        <ArrowRight size={15} strokeWidth={1.7} />
                      </div>
                      <div className={`wm-flow-node shield ${active.tone}`}>
                        <div className="wm-flow-k">02 · Watchman gate</div>
                        <div className="wm-flow-v">{active.gateAction}</div>
                      </div>
                      <div className="wm-flow-arrow" aria-hidden="true">
                        <ArrowRight size={15} strokeWidth={1.7} />
                      </div>
                      <div className="wm-flow-node">
                        <div className="wm-flow-k">03 · Destination</div>
                        <div className="wm-flow-v">{active.destination}</div>
                      </div>
                    </div>

                    <pre className="wm-wb-code">
                      <code>
                        <span className="k">{active.requestLine}</span>
                        {'\n'}
                        <span className={isBad ? 'bad' : 'ok'}>{active.headerLine}</span>
                      </code>
                    </pre>

                    <div className="wm-wb-checks">
                      <div className="wm-wb-chips">
                        {active.checks.map((chk) => (
                          <span key={chk} className="wm-chip">
                            <Check size={12} strokeWidth={2} aria-hidden="true" />
                            <span>{chk}</span>
                          </span>
                        ))}
                      </div>
                      <span style={{ fontFamily: 'var(--font-code)', fontSize: '11.5px', color: 'var(--w-faint)' }}>
                        {active.receiptStatus}
                      </span>
                    </div>
                  </m.div>
                </AnimatePresence>
              </div>
            </div>
          </m.div>
        </div>
      </div>
    </section>
  );
}
