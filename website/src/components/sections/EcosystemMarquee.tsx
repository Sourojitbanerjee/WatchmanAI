import {
  Activity,
  Bot,
  Box,
  Code2,
  Cpu,
  GitBranch,
  Layers,
  Monitor,
  PlugZap,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import styles from './EcosystemMarquee.module.css';

const SUPPORTED_TOOLS = [
  { name: 'Claude Code', Icon: Terminal },
  { name: 'Cursor', Icon: Code2 },
  { name: 'VS Code', Icon: Monitor },
  { name: 'Windsurf', Icon: Layers },
  { name: 'MCP Servers', Icon: PlugZap },
  { name: 'Python Agents', Icon: Bot },
  { name: 'Linux', Icon: Cpu },
  { name: 'macOS', Icon: Shield },
  { name: 'Windows', Icon: Monitor },
  { name: 'Docker', Icon: Box },
  { name: 'Kubernetes', Icon: Server },
  { name: 'GitHub Actions', Icon: GitBranch },
  { name: 'OpenTelemetry', Icon: Activity },
] as const;

/**
 * Honest compatibility marquee listing only agents, editors, runtimes, and platforms
 * WatchmanAI actually mediates, wraps, deploys to, or exports telemetry for.
 */
export function EcosystemMarquee() {
  return (
    <section id="ecosystem" aria-label="Compatible tools and platforms" className={styles.band}>
      <div className={`container ${styles.headerRow}`}>
        <p className={styles.caption}>Works alongside the tools and environments you already run</p>
      </div>

      <div className={styles.viewport}>
        <div className={styles.track}>
          {[0, 1].map((dupIdx) => (
            <ul
              key={dupIdx}
              className={styles.list}
              aria-hidden={dupIdx === 1 ? true : undefined}
            >
              {SUPPORTED_TOOLS.map(({ name, Icon }) => (
                <li key={`${dupIdx}-${name}`} className={styles.item}>
                  <Icon size={15} strokeWidth={1.6} className={styles.icon} aria-hidden="true" />
                  <span className={styles.name}>{name}</span>
                </li>
              ))}
            </ul>
          ))}
        </div>
      </div>
    </section>
  );
}
