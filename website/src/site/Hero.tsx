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
  const isBad = active.tone === 'bad';

  return (
    <section id="top" className="wm-hero" aria-labelledby="hero-title">
      <div className="wm-hero-field" aria-hidden="true">
        <div className="wm-glow-1" />
        <div className="wm-glow-2" />
        <div className="wm-glow-3" />
      </div>

      <div className="wm-hero-top">
        <m.a
          href={RELEASE_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="wm-release-pill"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
        >
          <span className="wm-live-dot" aria-hidden="true" />
          <span className="wm-shimmer-text">v0.2.0 · Open-source Apache-2.0</span>
          <ArrowUpRight size={12} strokeWidth={1.8} aria-hidden="true" />
        </m.a>

        <m.h1
          id="hero-title"
          className="wm-hero-h1"
          initial={{ opacity: 0, y: 18, filter: 'blur(8px)' }}
          animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
          transition={{ duration: 0.65, delay: 0.05, ease: [0.22, 1, 0.36, 1] }}
        >
          The firewall built for AI agents.
        </m.h1>

        <m.p
          className="wm-hero-sub"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, delay: 0.14, ease: [0.22, 1, 0.36, 1] }}
        >
          WatchmanAI sits between Claude Code, Cursor, MCP servers, or Python agents and the internet—blocking leaked API keys, cloud SSRF, and malicious tools in microseconds.
        </m.p>

        <m.div
          className="wm-hero-cta"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.22, ease: [0.22, 1, 0.36, 1] }}
        >
          <button
            type="button"
            className="wm-btn wm-btn-accent"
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
          transition={{ duration: 0.45, delay: 0.28, ease: [0.22, 1, 0.36, 1] }}
        >
          <code>
            <span style={{ color: 'var(--bl)', marginRight: '7px' }} aria-hidden="true">$</span>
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

      {/* 3D Perspective App Shell (offset right) + Overlapping Discovery Card (left) */}
      <div className="wm-h1-stage">
        <m.div
          className="wm-h1-win"
          initial={{ opacity: 0, rotateX: 9, y: 34 }}
          animate={{ opacity: 1, rotateX: 0, y: 0 }}
          transition={{ duration: 1.25, delay: 0.22, ease: [0.22, 1, 0.36, 1] }}
        >
          <div className="wm-rail" aria-hidden="true">
            <div style={{ marginBottom: '6px' }}>
              <WatchmanMark size={22} tone="dark" />
            </div>
            <span className="wm-ri on"><Shield size={15} strokeWidth={1.7} /></span>
            <span className="wm-ri"><Activity size={15} strokeWidth={1.7} /></span>
            <span className="wm-ri"><Terminal size={15} strokeWidth={1.7} /></span>
            <span className="wm-ri"><KeyRound size={15} strokeWidth={1.7} /></span>
            <span className="wm-ri"><Lock size={15} strokeWidth={1.7} /></span>
          </div>

          <div className="wm-win-main">
            <div className="wm-sv-top">
              <div className="wm-sv-top-l">
                <span>Mediated traffic</span>
                <span className="wm-cnt">05 fixtures</span>
              </div>
              <span className="wm-acc">p50 14 µs</span>
            </div>

            <div role="tablist" aria-label="Mediated request fixtures">
              {HERO_CASES.map((item) => {
                const isSelected = item.id === active.id;
                const bad = item.tone === 'bad';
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
                      className="wm-tr-dot"
                      style={{ background: bad ? 'var(--rd)' : 'var(--gr)' }}
                      aria-hidden="true"
                    />
                    <span className="wm-tr-name">{item.label}</span>
                    <span className="wm-tr-path">{item.source}</span>
                    <span className={`wm-sp ${bad ? 'rd' : 'gr'}`}>
                      {bad ? <ShieldX size={12} strokeWidth={1.8} /> : <ShieldCheck size={12} strokeWidth={1.8} />}
                      {item.shortTag}
                    </span>
                  </button>
                );
              })}
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '12px',
                padding: '12px 16px',
                borderTop: '1px solid var(--line-row)',
                fontSize: '11.5px',
                color: 'var(--tx-mu)',
              }}
            >
              <span className="wm-skel" style={{ width: '64px' }} aria-hidden="true" />
              <span>Static fixture preview · click any row to inspect decision</span>
            </div>
          </div>
        </m.div>

        {/* Overlapping Floating Discovery Card */}
        <m.div
          className="wm-h1-disc"
          initial={{ opacity: 0, y: 42 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 1.1, delay: 0.45, ease: [0.22, 1, 0.36, 1] }}
        >
          <span className="wm-disc-rim" aria-hidden="true" />
          <AnimatePresence mode="wait" initial={false}>
            <m.div
              key={active.id}
              initial={{ opacity: 0, y: 5 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            >
              <div className="wm-disc-meta">
                <span>Inspector · {active.shortTag}</span>
                <span className={`wm-sp ${isBad ? 'rd' : 'gr'}`}>{active.verdict}</span>
              </div>
              <div className="wm-disc-title">{active.title}</div>
              <p className="wm-disc-desc">{active.summary}</p>
              <pre className="wm-disc-code">
                <code>
                  <span style={{ color: 'var(--bl)' }}>{active.requestLine}</span>
                  {'\n'}
                  <span style={{ color: isBad ? 'var(--rd)' : 'var(--gr)' }}>{active.headerLine}</span>
                </code>
              </pre>
              <div className="wm-disc-foot">
                <span>{active.checks.join(' · ')}</span>
                <span className="wm-acc">{active.receiptStatus}</span>
              </div>
            </m.div>
          </AnimatePresence>
        </m.div>
      </div>
    </section>
  );
}
