import { ARCHITECTURE_STAGES } from '../../data/architecture';
import type { ArchitectureStageId } from '../../data/architecture';
import { cn } from '../../lib/cn';
import styles from './ArchitectureDiagram.module.css';

interface ArchitectureDiagramProps {
  activeStageId: ArchitectureStageId;
  showBypass: boolean;
  onSelectStage: (id: ArchitectureStageId) => void;
}

const NODE_WIDTH = 152;
const NODE_HEIGHT = 86;
const NODE_Y = 76;
const NODE_XS = [20, 204, 388, 572, 756, 940] as const;

/**
 * Labelled interactive React + SVG architecture diagram.
 * Paired with a native button strip below so every stage is fully keyboard- and screen-reader accessible.
 */
export function ArchitectureDiagram({
  activeStageId,
  showBypass,
  onSelectStage,
}: ArchitectureDiagramProps) {
  return (
    <div className={styles.wrapper}>
      <div className={styles.diagramFrame}>
        <svg
          className={styles.svg}
          viewBox="0 0 1112 248"
          role="img"
          aria-label="Watchman security boundary pipeline: Agent to Boundary, Inspection, Policy, Enforcement, and Evidence, with unproxied direct socket bypass path underneath."
        >
          {/* Watchman mediated boundary enclosure covering stages 02-06 */}
          <rect
            x="186"
            y="42"
            width="922"
            height="136"
            rx="12"
            className={styles.boundaryEnclosure}
          />
          <text x="204" y="30" className={styles.boundaryLabel}>
            Watchman mediated boundary (supported listeners, bridges, and stdio pipes)
          </text>

          {/* Forward pipeline connectors */}
          {NODE_XS.slice(0, -1).map((x, idx) => {
            const x1 = x + NODE_WIDTH + 4;
            const x2 = (NODE_XS[idx + 1] ?? 0) - 8;
            const isInsideBypass = showBypass && idx >= 0;
            return (
              <g key={idx}>
                <line
                  x1={x1}
                  y1={NODE_Y + NODE_HEIGHT / 2}
                  x2={x2}
                  y2={NODE_Y + NODE_HEIGHT / 2}
                  className={cn(styles.flowLine, isInsideBypass && styles.flowDimmed)}
                />
                <polygon
                  points={`${x2},${NODE_Y + NODE_HEIGHT / 2 - 4} ${x2 + 6},${NODE_Y + NODE_HEIGHT / 2} ${x2},${NODE_Y + NODE_HEIGHT / 2 + 4}`}
                  className={cn(styles.flowArrow, isInsideBypass && styles.arrowDimmed)}
                />
              </g>
            );
          })}

          {/* Unmediated bypass path underneath */}
          <path
            d="M 96 164 L 96 208 L 1016 208 L 1016 184"
            className={cn(styles.bypassLine, showBypass && styles.bypassActive)}
          />
          <polygon
            points="1012,188 1016,181 1020,188"
            className={cn(styles.bypassArrow, showBypass && styles.bypassArrowActive)}
          />
          <text
            x="556"
            y="230"
            textAnchor="middle"
            className={cn(styles.bypassLabel, showBypass && styles.bypassLabelActive)}
          >
            Outside boundary: direct subprocess TCP/UDP/Unix sockets or unproxied traffic bypass Watchman
          </text>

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
                <text x={x + 14} y={NODE_Y + 24} className={styles.nodeIndex}>
                  {stage.index}
                </text>
                <text x={x + 14} y={NODE_Y + 48} className={styles.nodeTitle}>
                  {stage.label}
                </text>
                <text x={x + 14} y={NODE_Y + 68} className={styles.nodeSub}>
                  {stage.shortRole}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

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
            </button>
          );
        })}
      </fieldset>
    </div>
  );
}
