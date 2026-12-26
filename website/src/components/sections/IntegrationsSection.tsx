import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  Globe,
  KeyRound,
  Network,
  Radio,
  Search,
  ShieldCheck,
  Terminal,
  Waypoints,
  Webhook,
} from 'lucide-react';
import visualRibbon from '../../assets/visual-ribbon.jpg';
import {
  EXCLUDED_INTEGRATIONS,
  INTEGRATION_GROUPS,
  MEDIATION_PROTOCOLS,
} from '../../data/integrations';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { SectionShell } from '../ui';
import styles from './IntegrationsSection.module.css';

const PRESET_SPECTRUM = [
  { name: 'audit.yaml', posture: 'Observe', level: 18, tone: 'subtle', note: 'Warn defaults; enforce: false' },
  { name: 'balanced.yaml', posture: 'Blocklist', level: 42, tone: 'accent', note: 'Default warn + safety floor' },
  { name: 'generic-agent.yaml', posture: 'Baseline', level: 55, tone: 'accent', note: 'General agent starting policy' },
  { name: 'claude-code.yaml', posture: 'Allowlist', level: 70, tone: 'accent', note: 'Coding-agent YAML allowlist' },
  { name: 'cursor.yaml', posture: 'Allowlist', level: 70, tone: 'accent', note: 'IDE-agent YAML allowlist' },
  { name: 'strict.yaml', posture: 'Deny-default', level: 88, tone: 'strong', note: 'Allowlist-only, default block' },
  { name: 'hostile-model.yaml', posture: 'Lockdown', level: 100, tone: 'strong', note: 'Restrictive hostile-input test' },
] as const;

const PROTOCOL_ICONS = [
  Globe,
  Network,
  Webhook,
  Terminal,
  Radio,
  Waypoints,
  Search,
  ShieldCheck,
  KeyRound,
  Activity,
] as const;

export function IntegrationsSection() {
  const [activeTab, setActiveTab] = useState<'exporters' | 'examples-deploy'>('exporters');
  const [canScrollLeft, setCanScrollLeft] = useState(false);
  const [canScrollRight, setCanScrollRight] = useState(true);
  const scopeRef = useRef<HTMLDivElement>(null);
  const trackRef = useRef<HTMLUListElement>(null);

  const activeGroup =
    INTEGRATION_GROUPS.find((g) => g.id === activeTab) ?? INTEGRATION_GROUPS[0];

  const updateScrollBounds = useCallback(() => {
    const el = trackRef.current;
    if (!el) return;
    const maxScroll = el.scrollWidth - el.clientWidth;
    setCanScrollLeft(el.scrollLeft > 4);
    setCanScrollRight(maxScroll - el.scrollLeft > 4);
  }, []);

  useEffect(() => {
    const el = trackRef.current;
    if (!el) return;
    updateScrollBounds();
    const ro = new ResizeObserver(updateScrollBounds);
    ro.observe(el);
    el.addEventListener('scroll', updateScrollBounds, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener('scroll', updateScrollBounds);
    };
  }, [updateScrollBounds]);

  useEffect(() => {
    if (prefersReducedMotion()) return;
    const scope = scopeRef.current;
    if (!scope) return;

    const ctx = gsap.context(() => {
      const protocolCards = scope.querySelectorAll('[data-protocol-card]');
      if (protocolCards.length > 0) {
        gsap.from(protocolCards, {
          y: 22,
          opacity: 0,
          duration: 0.65,
          stagger: 0.04,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: scope.querySelector('[data-protocol-track]'),
            start: 'top 88%',
            once: true,
          },
        });
      }

      const meters = scope.querySelectorAll<HTMLElement>('[data-meter-level]');
      if (meters.length > 0) {
        gsap.fromTo(
          meters,
          { scaleX: 0 },
          {
            scaleX: (_i: number, el: HTMLElement) => Number(el.dataset.meterLevel ?? '0'),
            duration: 0.85,
            stagger: 0.06,
            ease: 'power3.out',
            scrollTrigger: {
              trigger: scope.querySelector('[data-spectrum-list]'),
              start: 'top 86%',
              once: true,
            },
          },
        );
      }
    }, scope);

    return () => ctx.revert();
  }, []);

  const scrollProtocols = (direction: -1 | 1) => {
    const el = trackRef.current;
    if (!el) return;
    const firstSlide = el.querySelector<HTMLElement>('li');
    const step = firstSlide ? firstSlide.offsetWidth + 16 : el.clientWidth * 0.72;
    el.scrollBy({
      left: direction * step,
      behavior: prefersReducedMotion() ? 'auto' : 'smooth',
    });
  };

  return (
    <SectionShell
      id="integrations"
      headingId="integrations-heading"
      eyebrow="Ecosystem"
      title="What Watchman connects to,"
      mutedTitle="with zero hype."
      lead="Every protocol, exporter, starter YAML preset, and deployment manifest listed here lives in the repository. No native editor plugins or outside partnerships are claimed."
      surface="paper"
      ruleTop
      showSeam
    >
      <div ref={scopeRef} className={styles.wrapper}>
        {/* Atmospheric titanium ribbon seamlessly blended into pure #000000 */}
        <div className={styles.ribbonBackdrop} aria-hidden="true">
          <img
            src={visualRibbon}
            alt=""
            className={styles.ribbonImage}
            loading="lazy"
            decoding="async"
          />
        </div>

        {/* Apple-style horizontal snap-carousel for all 10 mediation protocols */}
        <div className={styles.protocolsBlock}>
          <div className={styles.protocolsHeader}>
            <h3 className={styles.blockHeading}>Mediation protocols & interfaces</h3>
            <span className={styles.protocolCount}>
              {MEDIATION_PROTOCOLS.length} surfaces
            </span>
          </div>

          <div
            className={cn(
              styles.carouselFrame,
              canScrollLeft && styles.fadeLeft,
              canScrollRight && styles.fadeRight,
            )}
          >
            <ul
              ref={trackRef}
              data-protocol-track
              className={styles.protocolTrack}
              aria-label="Mediation protocols and interfaces"
            >
              {MEDIATION_PROTOCOLS.map((item, idx) => {
                const Icon = PROTOCOL_ICONS[idx] ?? Globe;
                return (
                  <li key={item.name} className={styles.protocolSlide}>
                    <article data-protocol-card className={styles.protocolCard}>
                      <div className={styles.cardTop}>
                        <span className={styles.cardIconWrap} aria-hidden="true">
                          <Icon size={16} strokeWidth={1.6} />
                        </span>
                        <span className={styles.cardIndex}>
                          {String(idx + 1).padStart(2, '0')}
                        </span>
                      </div>
                      <div className={styles.cardText}>
                        <h4 className={styles.protocolName}>{item.name}</h4>
                        <p className={styles.protocolDetail}>{item.detail}</p>
                      </div>
                    </article>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className={styles.carouselControls}>
            <button
              type="button"
              className={styles.arrowBtn}
              aria-label="Scroll protocols left"
              disabled={!canScrollLeft}
              onClick={() => scrollProtocols(-1)}
            >
              <ChevronLeft size={18} strokeWidth={1.75} aria-hidden="true" />
            </button>
            <button
              type="button"
              className={styles.arrowBtn}
              aria-label="Scroll protocols right"
              disabled={!canScrollRight}
              onClick={() => scrollProtocols(1)}
            >
              <ChevronRight size={18} strokeWidth={1.75} aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* De-boxed Asymmetric Split: Framer Posture Spectrum + Tabbed Hairline List */}
        <div className={styles.splitRow}>
          <div className={styles.spectrumBlock}>
            <div className={styles.blockHeader}>
              <div>
                <h3 className={styles.cardTitle}>Starter policy posture spectrum</h3>
                <p className={styles.cardSub}>
                  Built-in YAML files inside <code>configs/</code> — not editor plugins or SDKs.
                </p>
              </div>
              <a
                href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/configuration.md"
                className={styles.sourceLink}
                target="_blank"
                rel="noopener noreferrer"
              >
                <span>configs</span>
                <ArrowUpRight size={12} strokeWidth={1.5} aria-hidden="true" />
              </a>
            </div>

            <ol className={styles.spectrumList} data-spectrum-list>
              {PRESET_SPECTRUM.map((preset) => (
                <li key={preset.name} className={styles.spectrumRow}>
                  <div className={styles.presetMeta}>
                    <code className={styles.presetName}>{preset.name}</code>
                    <span className={styles.presetNote}>{preset.note}</span>
                  </div>
                  <div className={styles.meterWrap} aria-label={`Strictness: ${preset.posture}`}>
                    <div className={styles.meterTrack}>
                      <div
                        data-meter-level={preset.level / 100}
                        className={cn(
                          styles.meterFill,
                          preset.tone === 'subtle' && styles.meterSubtle,
                          preset.tone === 'strong' && styles.meterStrong,
                        )}
                        style={{ transform: `scaleX(${preset.level / 100})` }}
                      />
                    </div>
                    <span className={styles.postureTag}>{preset.posture}</span>
                  </div>
                </li>
              ))}
            </ol>
          </div>

          <div className={styles.ecoBlock}>
            <div className={styles.ecoTabs} role="tablist" aria-label="Ecosystem categories">
              <button
                type="button"
                id="eco-tab-exporters"
                role="tab"
                aria-selected={activeTab === 'exporters'}
                aria-controls="eco-panel"
                className={cn(styles.ecoTab, activeTab === 'exporters' && styles.ecoTabActive)}
                onClick={() => setActiveTab('exporters')}
              >
                Telemetry & sinks
              </button>
              <button
                type="button"
                id="eco-tab-examples"
                role="tab"
                aria-selected={activeTab === 'examples-deploy'}
                aria-controls="eco-panel"
                className={cn(
                  styles.ecoTab,
                  activeTab === 'examples-deploy' && styles.ecoTabActive,
                )}
                onClick={() => setActiveTab('examples-deploy')}
              >
                Examples & deploy
              </button>
            </div>

            {activeGroup && (
              <div
                id="eco-panel"
                className={styles.ecoBody}
                role="tabpanel"
                aria-labelledby={
                  activeTab === 'exporters' ? 'eco-tab-exporters' : 'eco-tab-examples'
                }
              >
                <p className={styles.ecoCaveat}>{activeGroup.caveat}</p>
                <ul className={styles.ecoList}>
                  {activeGroup.items.map((item) => (
                    <li key={item.name} className={styles.ecoRow}>
                      <span className={styles.ecoName}>{item.name}</span>
                      <span className={styles.ecoDetail}>{item.detail}</span>
                    </li>
                  ))}
                </ul>
                <a
                  href={activeGroup.sourceUrl}
                  className={styles.sourceLink}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <span>{activeGroup.sourceLabel}</span>
                  <ArrowUpRight size={12} strokeWidth={1.5} aria-hidden="true" />
                </a>
              </div>
            )}
          </div>
        </div>

        {/* Honest 4-column Exclusions Strip on pure #000000 */}
        <div className={styles.exclusionsBand}>
          <span className={styles.exclusionsLabel}>Explicitly not included</span>
          <ul className={styles.exclusionsGrid}>
            {EXCLUDED_INTEGRATIONS.map((item) => (
              <li key={item.name} className={styles.exclusionCell}>
                <span className={styles.exclusionName}>{item.name}</span>
                <p className={styles.exclusionReason}>{item.reason}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </SectionShell>
  );
}
