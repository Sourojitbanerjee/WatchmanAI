import { ArrowRight, ArrowUp } from 'lucide-react';
import {
  CODE_OF_CONDUCT_URL,
  CONTRIBUTING_URL,
  INTEGRATION_EXAMPLES_URL,
  LICENSE_URL,
  README_URL,
  SECURITY_POLICY_URL,
} from '../../data/documentation';
import { DOCS_URL, REPO_URL } from '../../data/navigation';
import { smoothScrollToAnchor } from '../../lib/gsapEngine';
import { CrosshairRow, RollingText, WatchmanMark } from '../ui';
import styles from './SiteFooter.module.css';

interface SiteFooterProps {
  scrollProgress?: number;
  onOpenConsole?: () => void;
}

const SITE_LINKS = [
  { label: 'Overview', href: '#top' },
  { label: 'Walkthrough', href: '#demo' },
  { label: 'How it works', href: '#architecture' },
  { label: 'What it covers', href: '#capabilities' },
  { label: 'Network paths', href: '#network' },
  { label: 'Evidence', href: '#evidence' },
] as const;

const DOCS_LINKS = [
  { label: 'README', href: README_URL },
  { label: 'All documentation', href: DOCS_URL },
  { label: 'Integration examples', href: INTEGRATION_EXAMPLES_URL },
  { label: 'Integrations on page', href: '#integrations' },
] as const;

const PROJECT_LINKS = [
  { label: 'GitHub repository', href: REPO_URL },
  { label: 'Contributing', href: CONTRIBUTING_URL },
  { label: 'Security policy', href: SECURITY_POLICY_URL },
  { label: 'Code of conduct', href: CODE_OF_CONDUCT_URL },
  { label: 'Apache-2.0 License', href: LICENSE_URL },
] as const;

export function SiteFooter({ scrollProgress = 0, onOpenConsole }: SiteFooterProps) {
  const barScale = Math.max(0.08, Math.min(1, scrollProgress));

  return (
    <footer className={`surface-paper section-rule-top ${styles.footer}`}>
      <div className="container">
        <div className={styles.topGrid}>
          <div className={styles.brandCol}>
            <a
              href="#top"
              className={styles.brand}
              aria-label="Watchman back to top"
              onClick={(e) => {
                e.preventDefault();
                smoothScrollToAnchor('top');
              }}
            >
              <WatchmanMark size={20} />
              <span className={styles.wordmark}>Watchman</span>
            </a>
            <p className={styles.summary}>
              An open-source security boundary for AI agents, written in Go. Pre-release source code with project-authored reviews only and no independent third-party audit yet.
            </p>
          </div>

          <nav className={styles.navCol} aria-label="Site sections">
            <h2 className={styles.colTitle}>On this page</h2>
            <ul className={styles.list}>
              {SITE_LINKS.map((link) => (
                <li key={link.href}>
                  <a
                    href={link.href}
                    className={styles.link}
                    onClick={(e) => {
                      e.preventDefault();
                      smoothScrollToAnchor(link.href.slice(1));
                    }}
                  >
                    <RollingText text={link.label} />
                  </a>
                </li>
              ))}
            </ul>
          </nav>

          <nav className={styles.navCol} aria-label="Documentation">
            <h2 className={styles.colTitle}>Documentation</h2>
            <ul className={styles.list}>
              {DOCS_LINKS.map((link) => {
                const isExternal = link.href.startsWith('http');
                return (
                  <li key={link.label}>
                    <a
                      href={link.href}
                      className={isExternal ? styles.sweepLink : styles.link}
                      target={isExternal ? '_blank' : undefined}
                      rel={isExternal ? 'noopener noreferrer' : undefined}
                    >
                      <RollingText text={link.label} />
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>

          <nav className={styles.navCol} aria-label="Project links">
            <h2 className={styles.colTitle}>Project</h2>
            <ul className={styles.list}>
              {PROJECT_LINKS.map((link) => (
                <li key={link.label}>
                  <a
                    href={link.href}
                    className={styles.sweepLink}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    <RollingText text={link.label} />
                  </a>
                </li>
              ))}
            </ul>
          </nav>
        </div>

        <div className={styles.bottomBar}>
          <ul className={styles.metaList}>
            <li>© 2026 Sourojit Banerjee</li>
            <li>Apache-2.0 License</li>
            <li>Static site · zero analytics or tracking</li>
          </ul>

          <button
            type="button"
            className={styles.topCircleBtn}
            aria-label="Scroll back to top"
            onClick={() => smoothScrollToAnchor('top')}
          >
            <span className={styles.topArrowStack} aria-hidden="true">
              <ArrowUp size={18} strokeWidth={1.75} className={styles.arrowMain} />
              <ArrowUp size={18} strokeWidth={1.75} className={styles.arrowEcho} />
            </span>
          </button>
        </div>
      </div>

      {/* Lusion-inspired dark NEXT SURFACE destination bar anchored at the page floor */}
      {onOpenConsole && (
        <button
          type="button"
          className={styles.nextBar}
          onClick={onOpenConsole}
        >
          <div className={`container ${styles.nextInner}`}>
            <div className={styles.nextMeta}>
              <span className={styles.nextKicker}>Next surface</span>
              <span className={styles.nextTitle}>Watchman Console</span>
            </div>

            <div className={styles.nextProgressWrap} aria-hidden="true">
              <div className={styles.nextTrack}>
                <div
                  className={styles.nextFill}
                  style={{ transform: `scaleX(${barScale})` }}
                />
              </div>
              <span className={styles.nextArrow}>
                <ArrowRight size={22} strokeWidth={1.6} />
              </span>
            </div>
          </div>
          <div className="container">
            <CrosshairRow count={5} className={styles.nextCrosshairs} />
          </div>
        </button>
      )}
    </footer>
  );
}
