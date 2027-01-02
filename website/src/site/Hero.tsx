import { useState } from 'react';
import { AnimatePresence, m } from 'motion/react';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Check,
  Copy,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
  ShieldX,
  Terminal,
} from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';
import { useCopyToClipboard } from '../hooks/useCopyToClipboard';
import { smoothScrollToAnchor } from '../lib/gsapEngine';
import { HERO_CASES, RELEASE_URL, type HeroCase } from './data';

interface HeroProps {
  onOpenConsole: () => void;
}

const WRAP_CMD = 'watchman wrap --landlock --seccomp --workspace . -- claude';
const DEFAULT_CASE = HERO_CASES[0] as HeroCase;

export function Hero({ onOpenConsole }: HeroProps) {
  const [selectedId, setSelectedId] = useState<string>(DEFAULT_CASE.id);
  const { status, copy } = useCopyToClipboard();
  const active = HERO_CASES.find((c) => c.id === selectedId) ?? DEFAULT_CASE;
  const isBlocked = active.tone === 'bad';

  return (
    <section id="top" className="wm-hero" aria-labelledby="hero-title">
      <div className="wm-hero-field" aria-hidden="true">
        <div className="wm-softbox-1" />
        <div className="wm-softbox-2" />
        <div className="wm-dither" />
      </div>

      <div className="wm-hero-top">
        <m.a
          href={RELEASE_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="wm-release-pill"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.48, ease: [0.22, 1, 0.36, 1] }}
        >
          <span className="wm-live-dot" aria-hidden="true" />
          <span className="wm-shimmer-text">v0.2.0 · Open-source Apache-2.0</span>
          <ArrowUpRight size={12} strokeWidth={1.8} aria-hidden="true" />
        </m.a>

        <m.h1
          id="hero-title"
          className="wm-hero-h1"
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.58, delay: 0.04, ease: [0.22, 1, 0.36, 1] }}
        >
          The firewall built
          <br />
          for AI agents.
        </m.h1>

        <m.p
          className="wm-hero-sub"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.52, delay: 0.12, ease: [0.22, 1, 0.36, 1] }}
        >
          One fast Go binary between Claude Code, Cursor, MCP servers, or Python agents and the internet—blocking leaked keys, cloud SSRF, and bad tools in microseconds.
        </m.p>

        <m.div
          className="wm-hero-cta"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.48, delay: 0.18, ease: [0.22, 1, 0.36, 1] }}
        >
          <button
            type="button"
            className="wm-btn wm-btn-primary"
            onClick={() => smoothScrollToAnchor('install')}
          >
            <span>Install free</span>
            <ArrowRight size={14} strokeWidth={1.8} aria-hidden="true" />
          </button>
          <button type="button" className="wm-btn wm-btn-ghost" onClick={onOpenConsole}>
            Open Console
          </button>
        </m.div>

        <m.div
          className="wm-cmd-line"
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.42, delay: 0.24, ease: [0.22, 1, 0.36, 1] }}
        >
          <code>
            <span style={{ color: 'var(--tx-mu)', marginRight: '8px' }} aria-hidden="true">$</span>
            {WRAP_CMD}
          </code>
          <button
            type="button"
            onClick={() => void copy(WRAP_CMD)}
            aria-label={status === 'copied' ? 'Copied' : 'Copy wrap command'}
          >
            {status === 'copied' ? <Check size={11} strokeWidth={2} /> : <Copy size={11} strokeWidth={1.8} />}
            <span>{status === 'copied' ? 'Copied' : 'Copy'}</span>
          </button>
        </m.div>
      </div>

      {/* Unified non-overlapping Liquid Glass split window (zero text bleed, 100% readable) */}
      <div className="wm-h1-stage">
        <m.div
          className="wm-hero-shell wm-liquid-shell"
          initial={{ opacity: 0, y: 26, rotateX: 4 }}
          animate={{ opacity: 1, y: 0, rotateX: 0 }}
          transition={{ duration: 0.9, delay: 0.22, ease: [0.22, 1, 0.36, 1] }}
        >
          <span className="wm-liquid-rim" aria-hidden="true" />
          <span className="wm-corner-catch wm-catch-l" aria-hidden="true" />
          <span className="wm-corner-catch wm-catch-r" aria-hidden="true" />

          {/* Left Icon Rail */}
          <div className="wm-rail" aria-hidden="true">
            <div style={{ marginBottom: '6px' }}>
              <WatchmanMark size={22} tone="dark" />
            </div>
            <span className="wm-ri on"><Shield size={15} strokeWidth={1.6} /></span>
            <span className="wm-ri"><Activity size={15} strokeWidth={1.6} /></span>
            <span className="wm-ri"><Terminal size={15} strokeWidth={1.6} /></span>
            <span className="wm-ri"><KeyRound size={15} strokeWidth={1.6} /></span>
            <span className="wm-ri"><Lock size={15} strokeWidth={1.6} /></span>
          </div>

          {/* Center Ledger + Right Inspector side-by-side — ZERO overlap */}
          <div className="wm-hero-grid-shell">
            <div className="wm-win-ledger">
              <div className="wm-sv-top">
                <div className="wm-sv-top-l">
                  <span>Mediated traffic</span>
                  <span className="wm-cnt">5 fixtures</span>
                </div>
                <span className="wm-acc">p50 14 µs</span>
              </div>

              <div role="tablist" aria-label="Mediated request fixtures" className="wm-tr-list">
                {HERO_CASES.map((item) => {
                  const isSelected = item.id === active.id;
                  const blocked = item.tone === 'bad';
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="tab"
                      aria-selected={isSelected}
                      className={`wm-tr${isSelected ? ' is-active' : ''}`}
                      onClick={() => setSelectedId(item.id)}
                    >
                      <span
                        className={`wm-tr-dot ${blocked ? 'solid' : 'hollow'}`}
                        aria-hidden="true"
                      />
                      <span className="wm-tr-stack">
                        <span className="wm-tr-name">{item.label}</span>
                        <span className="wm-tr-sub">{item.source}</span>
                      </span>
                      <span className={`wm-sp ${blocked ? 'solid' : 'quiet'}`}>
                        {blocked ? (
                          <ShieldX size={11} strokeWidth={2} aria-hidden="true" />
                        ) : (
                          <ShieldCheck size={11} strokeWidth={1.8} aria-hidden="true" />
                        )}
                        {item.shortTag}
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="wm-ledger-foot">
                <span className="wm-skel" style={{ width: '56px' }} aria-hidden="true" />
                <span>Static fixture preview · select a row to inspect</span>
              </div>
            </div>

            <div className="wm-win-inspector" role="tabpanel">
              <AnimatePresence mode="wait" initial={false}>
                <m.div
                  key={active.id}
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -3 }}
                  transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
                  className="wm-insp-inner"
                >
                  <div className="wm-insp-top">
                    <span className="wm-insp-label">Decision · {active.shortTag}</span>
                    <span className={`wm-sp ${isBlocked ? 'solid' : 'quiet'}`}>
                      {isBlocked ? 'Blocked' : 'Allowed'}
                    </span>
                  </div>

                  <h2 className="wm-insp-title">{active.title}</h2>
                  <p className="wm-insp-desc">{active.summary}</p>

                  <pre className="wm-insp-code">
                    <code>
                      <span className="wm-code-req">{active.requestLine}</span>
                      {'\n'}
                      <span className="wm-code-hdr">{active.headerLine}</span>
                    </code>
                  </pre>

                  <div className="wm-insp-foot">
                    <span className="wm-insp-checks">{active.checks.join(' · ')}</span>
                    <span className="wm-acc">{isBlocked ? 'Receipt logged' : 'Signed header'}</span>
                  </div>
                </m.div>
              </AnimatePresence>
            </div>
          </div>
        </m.div>
      </div>
    </section>
  );
}
