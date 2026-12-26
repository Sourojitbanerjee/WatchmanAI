import { useEffect, useRef } from 'react';
import visualContainment from '../../assets/visual-containment.jpg';
import { ARCHITECTURE_STAGES } from '../../data/architecture';
import type { ArchitectureStageId } from '../../data/architecture';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import styles from './ArchitectureDiagram.module.css';

interface ArchitectureDiagramProps {
  activeStageId: ArchitectureStageId;
  showBypass: boolean;
  onSelectStage: (id: ArchitectureStageId) => void;
}

const NODE_WIDTH = 160;
const NODE_HEIGHT = 96;
const NODE_Y = 74;
const NODE_XS = [16, 208, 400, 592, 784, 976] as const;

/**
 * Spatial SVG architecture blueprint on pure #000000 with machined containment visual depth.
 * ScrollTrigger animates connectors (DrawSVGPlugin) across 01 Agent -> 06 Evidence,
 * staggers SSRF/DLP/INJECTION chips, and drives subtle scrubbed parallax between
 * the upper boundary plane and lower network_mode: deny bypass plane.
 */
export function ArchitectureDiagram({
  activeStageId,
  showBypass,
  onSelectStage,
}: ArchitectureDiagramProps) {
  const frameRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const frame = frameRef.current;
    if (!frame || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({
        scrollTrigger: {
          trigger: frame,
          start: 'top 82%',
          once: true,
        },
      });

      // Draw forward base connectors and ConnRegistry feedback arc cleanly with DrawSVGPlugin
      tl.fromTo(
        '[data-arch-draw]',
        { drawSVG: '0%' },
        {
          drawSVG: '100%',
          duration: 0.72,
          stagger: 0.08,
          ease: 'power2.out',
        },
        0,
      )
        .fromTo(
          '[data-arch-pulse]',
          { opacity: 0 },
          { opacity: 0.72, duration: 0.45, stagger: 0.06, ease: 'power2.out', clearProps: 'opacity' },
          0.3,
        )
        .fromTo(
          '[data-arch-chip]',
          { opacity: 0, y: 8 },
          {
            opacity: 1,
            y: 0,
            duration: 0.48,
            stagger: 0.09,
            ease: 'power3.out',
            clearProps: 'transform,opacity',
          },
          0.35,
        );

      // Subtle scrubbed parallax between background containment visual, upper boundary, and lower bypass plane
      gsap.fromTo(
        '[data-arch-visual]',
        { yPercent: -8, scale: 1.02 },
        {
          yPercent: 8,
          scale: 1.02,
          ease: 'none',
          scrollTrigger: {
            trigger: frame,
            start: 'top bottom',
            end: 'bottom top',
            scrub: 0.7,
          },
        },
      );

      gsap.fromTo(
        '[data-arch-upper]',
        { y: -3 },
        {
          y: 3,
          ease: 'none',
          scrollTrigger: {
            trigger: frame,
            start: 'top bottom',
            end: 'bottom top',
            scrub: 0.6,
          },
        },
      );

      gsap.fromTo(
        '[data-arch-bypass]',
        { y: 6 },
        {
          y: -4,
          ease: 'none',
          scrollTrigger: {
            trigger: frame,
            start: 'top bottom',
            end: 'bottom top',
            scrub: 0.6,
          },
        },
      );
    }, frame);

    return () => ctx.revert();
  }, []);

  return (
    <div className={styles.wrapper}>
      <div ref={frameRef} className={styles.diagramFrame}>
        {/* Atmospheric CNC containment rings blending seamlessly into #000000 */}
        <img
          src={visualContainment}
          alt=""
          aria-hidden="true"
          data-arch-visual
          className={styles.bgVisual}
        />

        <div className={styles.svgScroll}>
          <svg
            className={styles.svg}
            viewBox="0 0 1152 300"
            role="img"
            aria-label="Watchman multi-layer security boundary pipeline: Agent to Boundary, Inspection (SSRF, DLP, Injection), Policy, Enforcement (with ConnRegistry teardown), and Evidence (schema v2 hash chain), contrasting optional OS network_mode deny with unproxied direct socket bypass underneath."
          >
            {/* Unmediated bypass / OS isolation plane underneath (rendered first so vertical stems tuck cleanly behind Agent & Evidence nodes) */}
            <g data-arch-bypass>
              <rect
                x="16"
                y="224"
                width="1128"
                height="56"
                rx="10"
                className={cn(styles.bypassPlane, showBypass && styles.bypassPlaneActive)}
              />
              <path
                d="M 96 156 L 96 252 L 1056 252 L 1056 176"
                className={cn(styles.bypassLine, showBypass && styles.bypassActive)}
              />
              <polygon
                points="1052,181 1056,173 1060,181"
                className={cn(styles.bypassArrow, showBypass && styles.bypassArrowActive)}
              />
              <rect
                x="206"
                y="238"
                width="740"
                height="28"
                rx="5"
                className={styles.bypassLabelBg}
              />
              <text
                x="576"
                y="256"
                textAnchor="middle"
                className={cn(styles.bypassLabel, showBypass && styles.bypassLabelActive)}
              >
                Default inherit: direct subprocess TCP, UDP, or Unix sockets skip Watchman · Enable sandbox.network_mode: deny or OS firewall
              </text>
            </g>

            {/* Upper Watchman boundary plane (01 Agent -> 06 Evidence) */}
            <g data-arch-upper>
              <rect
                x="194"
                y="34"
                width="950"
                height="172"
                rx="14"
                className={cn(styles.boundaryEnclosure, showBypass && styles.enclosureDim)}
              />
              <line x1="210" y1="34" x2="364" y2="34" className={styles.enclosureSeam} />
              <text x="210" y="21" className={styles.boundaryLabel}>
                Watchman runtime boundary · supported listeners, bridges, and stdio pipes
              </text>
              <text x="1136" y="21" textAnchor="end" className={styles.boundaryMeta}>
                Go 1.26 · fail-closed core floor
              </text>

              {/* Kill-switch / ConnRegistry feedback arc from Enforcement to Boundary */}
              <path
                data-arch-draw
                d="M 864 74 L 864 54 L 288 54 L 288 74"
                className={cn(
                  styles.arcBase,
                  (activeStageId === 'enforcement' || activeStageId === 'boundary') &&
                    !showBypass &&
                    styles.arcBaseActive,
                  showBypass && styles.flowDimmed,
                )}
              />
              <path
                d="M 864 74 L 864 54 L 288 54 L 288 74"
                className={cn(
                  styles.arcLine,
                  (activeStageId === 'enforcement' || activeStageId === 'boundary') &&
                    !showBypass &&
                    styles.arcActive,
                  showBypass && styles.flowDimmed,
                )}
              />
              <rect
                x="366"
                y="43"
                width="420"
                height="22"
                rx="4"
                fill="#050506"
                className={cn(styles.arcLabelBg, showBypass && styles.labelDimmed)}
              />
              <text
                x="576"
                y="57.5"
                textAnchor="middle"
                className={cn(styles.arcLabel, showBypass && styles.labelDimmed)}
              >
                ConnRegistry kill-switch teardown (SSE · WS · CONNECT · MCP)
              </text>

              {/* Forward animated signal connectors */}
              {NODE_XS.slice(0, -1).map((x, idx) => {
                const x1 = x + NODE_WIDTH + 2;
                const x2 = (NODE_XS[idx + 1] ?? 0) - 8;
                const midY = NODE_Y + NODE_HEIGHT / 2;
                const isActiveEdge =
                  !showBypass &&
                  (ARCHITECTURE_STAGES[idx]?.id === activeStageId ||
                    ARCHITECTURE_STAGES[idx + 1]?.id === activeStageId);
                return (
                  <g key={idx}>
                    <line
                      data-arch-draw
                      x1={x1}
                      y1={midY}
                      x2={x2}
                      y2={midY}
                      className={cn(
                        styles.flowBase,
                        showBypass && styles.flowDimmed,
                      )}
                    />
                    <line
                      data-arch-pulse
                      x1={x1}
                      y1={midY}
                      x2={x2}
                      y2={midY}
                      className={cn(
                        styles.flowPulse,
                        isActiveEdge && styles.flowPulseStrong,
                        showBypass && styles.flowDimmed,
                      )}
                    />
                    <polygon
                      points={`${x2},${midY - 4} ${x2 + 6},${midY} ${x2},${midY + 4}`}
                      className={cn(
                        styles.flowArrow,
                        isActiveEdge && styles.arrowStrong,
                        showBypass && styles.arrowDimmed,
                      )}
                    />
                  </g>
                );
              })}

              {/* Parallel scanner fan-out chips below stage 03 (Inspection) */}
              <g className={cn(showBypass && styles.labelDimmed)}>
                <line data-arch-draw x1="480" y1="170" x2="480" y2="180" className={styles.subTick} />
                <line data-arch-draw x1="418" y1="180" x2="542" y2="180" className={styles.subTick} />
                <g data-arch-chip>
                  <rect x="396" y="184" width="44" height="16" rx="3" className={styles.subChipBg} />
                  <text x="418" y="195.5" textAnchor="middle" className={styles.subChipText}>
                    SSRF
                  </text>
                </g>
                <g data-arch-chip>
                  <rect x="460" y="184" width="40" height="16" rx="3" className={styles.subChipBg} />
                  <text x="480" y="195.5" textAnchor="middle" className={styles.subChipText}>
                    DLP
                  </text>
                </g>
                <g data-arch-chip>
                  <rect x="508" y="184" width="68" height="16" rx="3" className={styles.subChipBg} />
                  <text x="542" y="195.5" textAnchor="middle" className={styles.subChipText}>
                    INJECTION
                  </text>
                </g>
              </g>

              {/* Six stage nodes */}
              {ARCHITECTURE_STAGES.map((stage, idx) => {
                const x = NODE_XS[idx] ?? 0;
                const isSelected = stage.id === activeStageId;
                const isDimmed = showBypass && stage.id !== 'agent';
                return (
                  <g
                    key={stage.id}
                    className={cn(
                      styles.nodeGroup,
                      isSelected && !isDimmed && styles.nodeActive,
                      isDimmed && styles.nodeDimmed,
                    )}
                    onClick={() => onSelectStage(stage.id)}
                  >
                    <rect
                      x={x}
                      y={NODE_Y}
                      width={NODE_WIDTH}
                      height={NODE_HEIGHT}
                      rx="8"
                      className={styles.nodeRect}
                    />
                    {isSelected && !isDimmed && (
                      <rect
                        x={x + 1}
                        y={NODE_Y + 1}
                        width={NODE_WIDTH - 2}
                        height="2"
                        rx="1"
                        className={styles.nodeTopAccent}
                      />
                    )}
                    <text x={x + 14} y={NODE_Y + 26} className={styles.nodeIndex}>
                      {stage.index}
                    </text>
                    {stage.id !== 'agent' && (
                      <text
                        x={x + NODE_WIDTH - 14}
                        y={NODE_Y + 26}
                        textAnchor="end"
                        className={styles.nodeLayerTag}
                      >
                        {stage.id === 'evidence' ? 'v2' : 'core'}
                      </text>
                    )}
                    <text x={x + 14} y={NODE_Y + 52} className={styles.nodeTitle}>
                      {stage.label}
                    </text>
                    <text x={x + 14} y={NODE_Y + 74} className={styles.nodeSub}>
                      {stage.shortRole}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>
      </div>

      {/* Synchronized hairline stage selector strip (keyboard accessible) */}
      <fieldset className={styles.selectorStrip}>
        <legend className="sr-only">Select architecture stage</legend>
        {ARCHITECTURE_STAGES.map((stage) => {
          const isSelected = stage.id === activeStageId;
          return (
            <button
              key={stage.id}
              type="button"
              aria-pressed={isSelected}
              className={cn(styles.selectorButton, isSelected && styles.selectorActive)}
              onClick={() => onSelectStage(stage.id)}
            >
              <span className={styles.selectorIndex}>{stage.index}</span>
              <span className={styles.selectorLabel}>{stage.label}</span>
              <span className={styles.selectorSub}>{stage.shortRole}</span>
            </button>
          );
        })}
      </fieldset>
    </div>
  );
}
