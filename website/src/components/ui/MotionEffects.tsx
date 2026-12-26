import { useEffect, useRef, useState } from 'react';
import type { CSSProperties, MouseEvent, ReactNode } from 'react';
import { ArrowRight } from 'lucide-react';
import { cn } from '../../lib/cn';
import { prefersReducedMotion } from '../../lib/gsapEngine';
import styles from './MotionEffects.module.css';

/* ── SpotlightCard (Skiper UI × Vengeance UI × Linear pointer luminance) ────────────────── */
interface SpotlightCardProps {
  children: ReactNode;
  className?: string | undefined;
  spotlightColor?: string | undefined;
}

export function SpotlightCard({
  children,
  className,
  spotlightColor = 'rgba(92, 168, 255, 0.14)',
}: SpotlightCardProps) {
  const ref = useRef<HTMLDivElement>(null);

  const onMouseMove = (e: MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el || prefersReducedMotion()) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${e.clientX - rect.left}px`);
    el.style.setProperty('--my', `${e.clientY - rect.top}px`);
  };

  return (
    <div
      ref={ref}
      onMouseMove={onMouseMove}
      className={cn(styles.spotlightCard, className)}
      style={{ '--spot-color': spotlightColor } as CSSProperties}
    >
      <span className={styles.spotlightGlow} aria-hidden="true" />
      <div className={styles.spotlightInner}>{children}</div>
    </div>
  );
}

/* ── BorderBeam (Beam AI × Motion Primitives subtle perimeter light trace) ──────────────── */
interface BorderBeamProps {
  className?: string | undefined;
  durationSec?: number | undefined;
  colorFrom?: string | undefined;
  colorTo?: string | undefined;
}

export function BorderBeam({
  className,
  durationSec = 9,
  colorFrom = 'rgba(92, 168, 255, 0.72)',
  colorTo = 'rgba(150, 203, 255, 0.08)',
}: BorderBeamProps) {
  return (
    <span
      aria-hidden="true"
      className={cn(styles.borderBeam, className)}
      style={
        {
          '--beam-dur': `${durationSec}s`,
          '--beam-from': colorFrom,
          '--beam-to': colorTo,
        } as CSSProperties
      }
    />
  );
}

/* ── SlidingNumber (Motion Primitives eased tabular figure tween) ────────────────────────── */
interface SlidingNumberProps {
  value: number;
  className?: string | undefined;
  durationMs?: number | undefined;
}

export function SlidingNumber({ value, className, durationMs = 420 }: SlidingNumberProps) {
  const [display, setDisplay] = useState<number>(value);
  const prevRef = useRef<number>(value);

  useEffect(() => {
    const start = prevRef.current;
    prevRef.current = value;
    if (start === value || prefersReducedMotion()) {
      setDisplay(value);
      return;
    }

    let rafId = 0;
    const t0 = performance.now();
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / durationMs);
      const eased = 1 - Math.pow(1 - p, 4);
      setDisplay(Math.round(start + (value - start) * eased));
      if (p < 1) {
        rafId = window.requestAnimationFrame(step);
      }
    };
    rafId = window.requestAnimationFrame(step);
    return () => window.cancelAnimationFrame(rafId);
  }, [durationMs, value]);

  return <span className={cn('tabular-nums', className)}>{display}</span>;
}

/* ── RollingText (Lusion double-line vertical text flip on hover) ─────────────────────────
 * Parent interactive element should carry class `wm-roll-trigger` or hover this span directly.
 */
interface RollingTextProps {
  text: string;
  className?: string | undefined;
}

export function RollingText({ text, className }: RollingTextProps) {
  return (
    <span className={cn(styles.rollWrap, className)}>
      <span className={styles.rollPrimary}>{text}</span>
      <span className={styles.rollClone} aria-hidden="true">
        {text}
      </span>
    </span>
  );
}

/* ── ScrambleLabel (Lusion ProjectItem hover glyph-decode tailored for Watchman security) ── */
const DECODE_GLYPHS = '0123456789ABCDEF_/:.-';

interface ScrambleLabelProps {
  text: string;
  className?: string | undefined;
}

export function ScrambleLabel({ text, className }: ScrambleLabelProps) {
  const [scrambled, setScrambled] = useState<string | null>(null);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) window.cancelAnimationFrame(rafRef.current);
    };
  }, []);

  const trigger = () => {
    if (prefersReducedMotion()) return;
    if (rafRef.current !== null) window.cancelAnimationFrame(rafRef.current);
    const start = performance.now();
    const duration = 340;
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const locked = Math.floor(progress * text.length);
      let out = '';
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i] ?? '';
        if (i < locked || ch === ' ') {
          out += ch;
        } else {
          out += DECODE_GLYPHS[Math.floor(Math.random() * DECODE_GLYPHS.length)] ?? ch;
        }
      }
      if (progress < 1) {
        setScrambled(out);
        rafRef.current = window.requestAnimationFrame(tick);
      } else {
        setScrambled(null);
        rafRef.current = null;
      }
    };
    rafRef.current = window.requestAnimationFrame(tick);
  };

  return (
    <span className={className} onMouseEnter={trigger} onFocus={trigger}>
      {scrambled ?? text}
    </span>
  );
}

/* ── KineticPill (Lusion dot-to-pill cobalt flood + sliding arrow + light magnetic pull) ── */
interface KineticPillProps {
  label: string;
  href?: string | undefined;
  target?: string | undefined;
  rel?: string | undefined;
  onClick?: (() => void) | undefined;
  tone?: 'light' | 'dark' | 'ghost' | undefined;
  compact?: boolean | undefined;
  className?: string | undefined;
  ariaLabel?: string | undefined;
}

export function KineticPill({
  label,
  href,
  target,
  rel,
  onClick,
  tone = 'light',
  compact = false,
  className,
  ariaLabel,
}: KineticPillProps) {
  const ref = useRef<HTMLElement | null>(null);

  const onMove = (e: MouseEvent<HTMLElement>) => {
    const el = ref.current;
    if (!el || prefersReducedMotion()) return;
    const rect = el.getBoundingClientRect();
    const dx = (e.clientX - (rect.left + rect.width / 2)) * 0.14;
    const dy = (e.clientY - (rect.top + rect.height / 2)) * 0.18;
    el.style.setProperty('--mag-x', `${dx.toFixed(1)}px`);
    el.style.setProperty('--mag-y', `${dy.toFixed(1)}px`);
  };

  const onLeave = () => {
    const el = ref.current;
    if (!el) return;
    el.style.setProperty('--mag-x', '0px');
    el.style.setProperty('--mag-y', '0px');
  };

  const inner = (
    <>
      <span className={styles.kpDot} aria-hidden="true" />
      <span className={styles.kpLabel}>
        <span className={styles.kpText}>{label}</span>
      </span>
      <span className={styles.kpArrow} aria-hidden="true">
        <ArrowRight size={compact ? 12 : 14} strokeWidth={1.85} />
      </span>
    </>
  );

  const classes = cn(
    styles.kineticPill,
    tone === 'light' && styles.kpLight,
    tone === 'dark' && styles.kpDark,
    tone === 'ghost' && styles.kpGhost,
    compact && styles.kpCompact,
    className,
  );

  if (href) {
    return (
      <a
        ref={(node) => {
          ref.current = node;
        }}
        href={href}
        target={target}
        rel={rel}
        aria-label={ariaLabel}
        className={classes}
        onMouseMove={onMove}
        onMouseLeave={onLeave}
        onClick={onClick}
      >
        {inner}
      </a>
    );
  }

  return (
    <button
      ref={(node) => {
        ref.current = node;
      }}
      type="button"
      aria-label={ariaLabel}
      className={classes}
      onMouseMove={onMove}
      onMouseLeave={onLeave}
      onClick={onClick}
    >
      {inner}
    </button>
  );
}

/* ── CrosshairRow (Lusion's signature `+` spatial registration frame) ─────────────────── */
interface CrosshairRowProps {
  label?: string | undefined;
  count?: 2 | 4 | 5 | undefined;
  className?: string | undefined;
}

export function CrosshairRow({ label, count = 4, className }: CrosshairRowProps) {
  const safeCount = label && count % 2 === 1 ? 4 : count;
  return (
    <div className={cn(styles.crosshairRow, className)} aria-hidden="true">
      {Array.from({ length: safeCount }, (_, idx) => (
        <span key={idx} className={styles.crossTick}>
          +
        </span>
      ))}
      {label && <span className={styles.crossLabel}>{label}</span>}
    </div>
  );
}

/* ── ScrollRail (Lusion fixed right-edge vertical precision progress indicator) ──────────── */
interface ScrollRailProps {
  progress: number;
}

export function ScrollRail({ progress }: ScrollRailProps) {
  const clamped = Math.min(1, Math.max(0, progress));
  const active = clamped > 0.015;
  return (
    <div
      className={cn(styles.scrollRail, active && styles.scrollRailVisible)}
      aria-hidden="true"
    >
      <div className={styles.scrollRailTrack}>
        <div
          className={styles.scrollRailBar}
          style={{ transform: `translateY(${clamped * 320}%)` }}
        />
      </div>
    </div>
  );
}
