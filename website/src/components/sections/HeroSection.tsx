import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Check, Copy, Terminal } from 'lucide-react';
import heroMonolith from '../../assets/hero-monolith.jpg';
import { RELEASE_URL, REPO_URL } from '../../data/navigation';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { KineticPill, RollingText } from '../ui';
import styles from './HeroSection.module.css';

const INSTALL_OPTIONS = [
  {
    id: 'wrap',
    label: 'Wrap agent',
    command: 'watchman wrap --landlock --seccomp --workspace . -- claude',
    hint: 'Starts an ephemeral loopback proxy and tears down cleanly on exit.',
  },
  {
    id: 'go',
    label: 'Go install',
    command: 'go install github.com/Sourojitbanerjee/WatchmanAI/cmd/watchman@v0.2.0',
    hint: 'Requires Go 1.26+. Single binary, 5 direct dependencies, Apache-2.0.',
  },
  {
    id: 'binary',
    label: 'Release binary',
    command: 'curl -sSfL https://github.com/Sourojitbanerjee/WatchmanAI/releases/download/v0.2.0/watchman_0.2.0_darwin_arm64.tar.gz | tar -xz',
    hint: 'Signed archives with CycloneDX 1.6 SBOMs and SHA-256 checksums.',
  },
  {
    id: 'docker',
    label: 'Docker',
    command: 'docker build -t watchman:0.2.0 . && docker run --rm -p 127.0.0.1:8888:8888 watchman:0.2.0',
    hint: 'Non-root distroless image (UID 65532) with read-only rootfs defaults.',
  },
] as const;

const PROOF_METRICS = [
  { value: '37 / 37', label: 'Offline attacks blocked' },
  { value: '0 / 13', label: 'False positives' },
  { value: '14 µs', label: 'Median scan latency' },
  { value: '5 deps', label: 'Direct Go modules' },
  { value: '27 / 27', label: 'Egress paths registered' },
  { value: 'Apache-2.0', label: 'No ELv2 paywall' },
] as const;

interface HeroSectionProps {
  onOpenConsole?: () => void;
}

export function HeroSection({ onOpenConsole }: HeroSectionProps) {
  const sectionRef = useRef<HTMLElement>(null);
  const copyGroupRef = useRef<HTMLDivElement>(null);
  const [installId, setInstallId] = useState<(typeof INSTALL_OPTIONS)[number]['id']>('go');
  const { status, copy } = useCopyToClipboard();
  const copied = status === 'copied';

  const activeInstall =
    INSTALL_OPTIONS.find((opt) => opt.id === installId) ?? INSTALL_OPTIONS[0];

  useEffect(() => {
    const section = sectionRef.current;
    if (!section || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const items = copyGroupRef.current?.querySelectorAll('[data-hero-intro]');
      if (items && items.length > 0) {
        gsap.from(items, {
          y: 18,
          opacity: 0,
          duration: 0.72,
          stagger: 0.06,
          delay: 0.04,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
        });
      }
    }, section);

    return () => ctx.revert();
  }, []);

  return (
    <section
      id="top"
      ref={sectionRef}
      aria-labelledby="hero-heading"
      className={styles.hero}
    >
      <div className={styles.sceneBackdrop} aria-hidden="true">
        <img
          src={heroMonolith}
          alt=""
          className={styles.sceneImage}
          decoding="async"
          fetchPriority="high"
        />
        <div className={styles.sceneScrim} />
      </div>

      <div className={`container ${styles.inner}`}>
        <div ref={copyGroupRef} className={styles.copyColumn}>
          <a
            href={RELEASE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className={styles.releaseLink}
            data-hero-intro
          >
            <span className={styles.releaseDot} aria-hidden="true" />
            <span className={styles.releaseText}>v0.2.0 released — Hybrid PQ & Merkle Transparency</span>
            <ArrowUpRight size={14} strokeWidth={1.6} aria-hidden="true" />
          </a>

          <h1 id="hero-heading" className={styles.headline} data-hero-intro>
            <span className={styles.headlinePrimary}>Firewall every AI agent.</span>
            <span className={styles.headlineMuted}>Verify every byte offline.</span>
          </h1>

          <p className={styles.lead} data-hero-intro>
            One Apache-2.0 Go binary that mediates HTTP, WebSocket, MCP, and A2A traffic, isolates subprocesses with Landlock and seccomp, and seals every action under hybrid post-quantum signatures.
          </p>

          <div className={styles.actions} data-hero-intro>
            <KineticPill
              href={RELEASE_URL}
              target="_blank"
              rel="noopener noreferrer"
              label="Download v0.2.0"
              tone="light"
            />
            <KineticPill
              label="Open Console"
              tone="dark"
              onClick={onOpenConsole}
            />
            <a
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className={styles.ghostLink}
            >
              <RollingText text="Source on GitHub" />
              <ArrowUpRight size={14} strokeWidth={1.6} aria-hidden="true" />
            </a>
          </div>

          <div className={styles.installBox} data-hero-intro>
            <div className={styles.installTabs} role="tablist" aria-label="Install methods">
              <Terminal size={14} strokeWidth={1.5} className={styles.termIcon} aria-hidden="true" />
              {INSTALL_OPTIONS.map((opt) => {
                const active = opt.id === activeInstall.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={cn(styles.installTab, active && styles.installTabActive)}
                    onClick={() => setInstallId(opt.id)}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
            <div className={styles.installRow}>
              <code className={styles.installCmd}>
                <span className={styles.promptChar} aria-hidden="true">$</span>
                <span>{activeInstall.command}</span>
              </code>
              <button
                type="button"
                className={styles.copyBtn}
                onClick={() => copy(activeInstall.command)}
                aria-label={copied ? 'Command copied' : 'Copy install command'}
              >
                {copied ? (
                  <>
                    <Check size={14} strokeWidth={1.8} aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy size={14} strokeWidth={1.6} aria-hidden="true" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <p className={styles.installHint}>{activeInstall.hint}</p>
          </div>
        </div>
      </div>

      <div className={`container ${styles.metricsRail}`}>
        <dl className={styles.metricsGrid} aria-label="Verified repository metrics">
          {PROOF_METRICS.map((m) => (
            <div key={m.label} className={styles.metricCell}>
              <dt className={styles.metricLabel}>{m.label}</dt>
              <dd className={styles.metricValue}>{m.value}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}
