import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  Globe,
  KeyRound,
  Network,
  Pause,
  Play,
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

const PROTOCOL_TAGS = [
  'POST /fetch',
  'HTTP · CONNECT',
  'RFC 6455 WS',
  'STDIO JSON-RPC',
  'HTTP · SSE',
  'WS / WSS',
  'CLI · NDJSON',
  'A2A · CARDS',
  'BEARER API',
  'GET /metrics',
] as const;

const BASE_DRIFT_PX_PER_SEC = 52;
const CARD_GAP_PX = 20;
const ARC_PERSPECTIVE_PX = 1050;
const ARC_MAX_DEG = 24;
const ARC_CURVE_Z_PX = 155;

function ProtocolArcCarousel() {
  const stageRef = useRef<HTMLDivElement>(null);
  const cardRefs = useRef<(HTMLElement | null)[]>([]);
  const reducedRef = useRef<boolean>(false);
  const offsetRef = useRef<number>(0);
  const velocityRef = useRef<number>(BASE_DRIFT_PX_PER_SEC);
  const impulseRef = useRef<number>(0);
  const hoveredRef = useRef<boolean>(false);
  const pausedRef = useRef<boolean>(false);
  const dragRef = useRef<{ active: boolean; lastX: number; lastT: number; dragVel: number }>({
    active: false,
    lastX: 0,
    lastT: 0,
    dragVel: 0,
  });

  const [paused, setPaused] = useState(false);

  const count = MEDIATION_PROTOCOLS.length;
  // Duplicate once (20 cards) for an infinite gap-free concave 3D ring on ultrawide screens
  const loopItems = [...MEDIATION_PROTOCOLS, ...MEDIATION_PROTOCOLS];

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    const stage = stageRef.current;
    if (!stage) return;

    reducedRef.current = prefersReducedMotion();
    if (reducedRef.current) return;

    let stageW = stage.clientWidth || 1440;
    let cardW = cardRefs.current[0]?.offsetWidth || 328;
    let pitch = cardW + CARD_GAP_PX;
    let loopW = count * pitch;
    let visible = true;

    const measure = () => {
      stageW = stage.clientWidth || 1440;
      const first = cardRefs.current[0];
      cardW = first ? first.offsetWidth : 328;
      pitch = cardW + CARD_GAP_PX;
      loopW = count * pitch;
    };

    const renderFrame = () => {
      const halfW = stageW * 0.5;
      const normSpan = Math.max(420, halfW * 1.05);
      const total = loopItems.length;
      const baseOffset = offsetRef.current;

      // Collect wrapped linear order around center, then lay cards out sequentially
      // outward from center using exact 3D projected left/right edges so EVERY gap
      // on the concave cinema wall (snapcn.dev style) is mathematically identical!
      const ordered: { idx: number; relX: number }[] = [];
      const totalSpan = total * pitch;
      for (let i = 0; i < total; i += 1) {
        let relX = (i * pitch - baseOffset) % totalSpan;
        if (relX < -totalSpan * 0.5) relX += totalSpan;
        if (relX > totalSpan * 0.5) relX -= totalSpan;
        ordered.push({ idx: i, relX });
      }
      ordered.sort((a, b) => a.relX - b.relX);

      // Helper: exact CSS rotateY(θ) maps (x, 0, 0) -> (x*cosθ, 0, -x*sinθ)
      const poseFor = (screenCenterRel: number) => {
        const d = Math.max(-1.45, Math.min(1.45, screenCenterRel / normSpan));
        const rotDeg = -d * ARC_MAX_DEG;
        const rotRad = (rotDeg * Math.PI) / 180;
        const wz = Math.min(ARC_CURVE_Z_PX, (d * d) * (ARC_CURVE_Z_PX * 0.52));
        const wx = (screenCenterRel * (ARC_PERSPECTIVE_PX - wz)) / ARC_PERSPECTIVE_PX;
        const hw = cardW * 0.5;
        const leftProj =
          ((wx - hw * Math.cos(rotRad)) * ARC_PERSPECTIVE_PX) /
          (ARC_PERSPECTIVE_PX - (wz + hw * Math.sin(rotRad)));
        const rightProj =
          ((wx + hw * Math.cos(rotRad)) * ARC_PERSPECTIVE_PX) /
          (ARC_PERSPECTIVE_PX - (wz - hw * Math.sin(rotRad)));
        return { d, rotDeg, wz, wx, leftProj, rightProj };
      };

      // Anchor the card closest to center, then step strictly left and right
      let anchorPos = 0;
      let bestDist = Infinity;
      for (let p = 0; p < ordered.length; p += 1) {
        const dist = Math.abs(ordered[p]!.relX);
        if (dist < bestDist) {
          bestDist = dist;
          anchorPos = p;
        }
      }

      const poses = new Array<{ d: number; rotDeg: number; wz: number; wx: number; leftProj: number; rightProj: number } | null>(total).fill(null);
      const anchor = ordered[anchorPos]!;
      const anchorPose = poseFor(anchor.relX);
      poses[anchor.idx] = anchorPose;

      // Step right with exact gap
      let prevRight = anchorPose.rightProj;
      for (let p = anchorPos + 1; p < ordered.length; p += 1) {
        const entry = ordered[p]!;
        let cx = prevRight + CARD_GAP_PX + cardW * 0.5;
        // 2 quick fixed-point iterations converge projected left edge to exact 0.1px
        let pose = poseFor(cx);
        cx += prevRight + CARD_GAP_PX - pose.leftProj;
        pose = poseFor(cx);
        cx += prevRight + CARD_GAP_PX - pose.leftProj;
        pose = poseFor(cx);
        poses[entry.idx] = pose;
        prevRight = pose.rightProj;
        if (pose.leftProj > halfW + 180) break;
      }

      // Step left with exact gap
      let nextLeft = anchorPose.leftProj;
      for (let p = anchorPos - 1; p >= 0; p -= 1) {
        const entry = ordered[p]!;
        let cx = nextLeft - CARD_GAP_PX - cardW * 0.5;
        let pose = poseFor(cx);
        cx += nextLeft - CARD_GAP_PX - pose.rightProj;
        pose = poseFor(cx);
        cx += nextLeft - CARD_GAP_PX - pose.rightProj;
        pose = poseFor(cx);
        poses[entry.idx] = pose;
        nextLeft = pose.leftProj;
        if (pose.rightProj < -halfW - 180) break;
      }

      const centerShift = halfW - cardW * 0.5;
      for (let i = 0; i < total; i += 1) {
        const el = cardRefs.current[i];
        const pose = poses[i];
        if (!el) continue;
        if (!pose) {
          el.style.visibility = 'hidden';
          continue;
        }
        el.style.visibility = 'visible';
        const opacity = Math.max(0.45, 1 - Math.max(0, Math.abs(pose.d) - 1.1) * 0.65);
        el.style.transform =
          `translate3d(${(centerShift + pose.wx).toFixed(2)}px, -50%, ${pose.wz.toFixed(2)}px) ` +
          `rotateY(${pose.rotDeg.toFixed(2)}deg)`;
        el.style.opacity = opacity.toFixed(3);
      }
    };

    measure();
    // Start nicely framed with card 01 dead center/slightly left of center
    offsetRef.current = pitch * 0.5;
    renderFrame();

    const ro = new ResizeObserver(() => {
      measure();
      renderFrame();
    });
    ro.observe(stage);

    const io = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0 },
    );
    io.observe(stage);

    let rafId = 0;
    let last = performance.now();

    const tick = (now: number) => {
      rafId = window.requestAnimationFrame(tick);
      const dt = Math.min(0.05, (now - last) * 0.001);
      last = now;
      if (!visible || document.hidden) return;

      const drag = dragRef.current;
      if (!drag.active) {
        const targetVel =
          hoveredRef.current || pausedRef.current ? 0 : BASE_DRIFT_PX_PER_SEC;
        velocityRef.current += (targetVel - velocityRef.current) * Math.min(1, dt * 5.2);

        // Blend manual nudge / post-drag momentum smoothly
        const impulseStep = impulseRef.current * Math.min(1, dt * 6.5);
        impulseRef.current -= impulseStep;
        offsetRef.current += velocityRef.current * dt + impulseStep;
      }

      // Keep offset bounded modulo loopW for float precision stability
      if (loopW > 0) {
        offsetRef.current = ((offsetRef.current % loopW) + loopW) % loopW;
      }

      renderFrame();
    };

    rafId = window.requestAnimationFrame(tick);

    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
      io.disconnect();
    };
  }, [count, loopItems.length]);

  const handleNudge = (direction: -1 | 1) => {
    const first = cardRefs.current[0];
    const step = (first ? first.offsetWidth : 328) + CARD_GAP_PX;
    if (prefersReducedMotion()) {
      const stage = stageRef.current;
      if (stage) stage.scrollBy({ left: direction * step, behavior: 'auto' });
      return;
    }
    impulseRef.current += direction * step;
  };

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (reducedRef.current) return;
    if ((e.target as HTMLElement).closest('button, a')) return;
    dragRef.current = {
      active: true,
      lastX: e.clientX,
      lastT: performance.now(),
      dragVel: 0,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag.active) return;
    const now = performance.now();
    const dx = e.clientX - drag.lastX;
    const dt = Math.max(8, now - drag.lastT);
    offsetRef.current -= dx;
    drag.dragVel = (-dx / dt) * 180;
    drag.lastX = e.clientX;
    drag.lastT = now;
  };

  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag.active) return;
    drag.active = false;
    impulseRef.current += Math.max(-420, Math.min(420, drag.dragVel));
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
  };

  return (
    <div className={styles.protocolsBlock}>
      <div className="container">
        <div className={styles.protocolsHeader}>
          <div className={styles.headerMeta}>
            <h3 className={styles.blockHeading}>Mediation protocols &amp; interfaces</h3>
            <span className={styles.protocolHint}>
              Drag, hover to pause, or step through all {count} surfaces
            </span>
          </div>
          <span className={styles.protocolCount}>{count} surfaces</span>
        </div>
      </div>

      {/* Full-bleed concave 3D panoramic carousel stage */}
      <div
        ref={stageRef}
        className={styles.arcViewport}
        onMouseEnter={() => {
          hoveredRef.current = true;
        }}
        onMouseLeave={() => {
          hoveredRef.current = false;
        }}
        onFocusCapture={() => {
          hoveredRef.current = true;
        }}
        onBlurCapture={() => {
          hoveredRef.current = false;
        }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <section className={styles.arcTrack} aria-label="Mediation protocols and interfaces">
          {loopItems.map((item, idx) => {
            const isClone = idx >= count;
            const realIdx = idx % count;
            const Icon = PROTOCOL_ICONS[realIdx] ?? Globe;
            const tag = PROTOCOL_TAGS[realIdx] ?? 'SURFACE';
            return (
              <article
                key={`${item.name}-${idx}`}
                ref={(el) => {
                  cardRefs.current[idx] = el;
                }}
                aria-hidden={isClone || undefined}
                className={styles.arcCard}
              >
                <div className={styles.cardTop}>
                  <span className={styles.cardIconWrap} aria-hidden="true">
                    <Icon size={16} strokeWidth={1.65} />
                  </span>
                  <span className={styles.cardIndex}>
                    {String(realIdx + 1).padStart(2, '0')}
                  </span>
                </div>

                <div className={styles.cardText}>
                  <h4 className={styles.protocolName}>{item.name}</h4>
                  <p className={styles.protocolDetail}>{item.detail}</p>
                </div>

                <div className={styles.cardFoot}>
                  <span className={styles.protocolTag}>{tag}</span>
                  <span className={styles.protocolDot} aria-hidden="true" />
                </div>
              </article>
            );
          })}
        </section>
      </div>

      <div className="container">
        <div className={styles.carouselControls}>
          <button
            type="button"
            className={styles.arrowBtn}
            aria-label={paused ? 'Resume carousel auto-scroll' : 'Pause carousel auto-scroll'}
            aria-pressed={paused}
            onClick={() => setPaused((p) => !p)}
          >
            {paused ? (
              <Play size={15} strokeWidth={1.8} aria-hidden="true" />
            ) : (
              <Pause size={15} strokeWidth={1.8} aria-hidden="true" />
            )}
          </button>
          <button
            type="button"
            className={styles.arrowBtn}
            aria-label="Previous protocol"
            onClick={() => handleNudge(-1)}
          >
            <ChevronLeft size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={styles.arrowBtn}
            aria-label="Next protocol"
            onClick={() => handleNudge(1)}
          >
            <ChevronRight size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}

export function IntegrationsSection() {
  const [activeTab, setActiveTab] = useState<'exporters' | 'examples-deploy'>('exporters');
  const scopeRef = useRef<HTMLDivElement>(null);

  const activeGroup =
    INTEGRATION_GROUPS.find((g) => g.id === activeTab) ?? INTEGRATION_GROUPS[0];

  useEffect(() => {
    if (prefersReducedMotion()) return;
    const scope = scopeRef.current;
    if (!scope) return;

    const ctx = gsap.context(() => {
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
              start: 'top 94%',
              once: true,
            },
          },
        );
      }
    }, scope);

    return () => ctx.revert();
  }, []);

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
        {/* Atmospheric titanium ribbon seamlessly blended into obsidian */}
        <div className={styles.ribbonBackdrop} aria-hidden="true">
          <img
            src={visualRibbon}
            alt=""
            className={styles.ribbonImage}
            loading="lazy"
            decoding="async"
          />
        </div>

        {/* Full-bleed concave 3D panoramic marquee inspired by snapcn.dev */}
        <ProtocolArcCarousel />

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
                Telemetry &amp; sinks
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
                Examples &amp; deploy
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

        {/* Honest 4-column Exclusions Strip */}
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
