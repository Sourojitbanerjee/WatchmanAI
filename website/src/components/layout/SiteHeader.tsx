import { useCallback, useEffect, useRef, useState } from 'react';
import { m, useReducedMotion } from 'motion/react';
import { LayoutDashboard, Menu, Search, X } from 'lucide-react';
import { PRIMARY_NAV_ITEMS } from '../../data/navigation';
import { useScrolled } from '../../hooks/useScrolled';
import { smoothScrollToAnchor } from '../../lib/gsapEngine';
import { cn } from '../../lib/cn';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { KineticPill, RollingText, WatchmanMark } from '../ui';
import { MobileNavDrawer } from './MobileNavDrawer';
import styles from './SiteHeader.module.css';

interface SiteHeaderProps {
  scrollProgress: number;
  onOpenConsole: () => void;
  onOpenCommand: () => void;
}

const DRAWER_ID = 'watchman-mobile-nav';
const TRACKED_SECTION_IDS = [
  'top',
  'ecosystem',
  'firewall-flow',
  'v02',
  'demo',
  'architecture',
  'capabilities',
  'network',
  'evidence',
  'integrations',
  'faq',
  'docs',
] as const;

const SECTION_TO_NAV: Record<(typeof TRACKED_SECTION_IDS)[number], string> = {
  top: '#top',
  ecosystem: '#firewall-flow',
  'firewall-flow': '#firewall-flow',
  v02: '#v02',
  demo: '#demo',
  architecture: '#demo',
  capabilities: '#capabilities',
  network: '#capabilities',
  evidence: '#capabilities',
  integrations: '#faq',
  faq: '#faq',
  docs: '#docs',
};

export function SiteHeader({ scrollProgress, onOpenConsole, onOpenCommand }: SiteHeaderProps) {
  const scrolled = useScrolled(16);
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeHref, setActiveHref] = useState('#top');
  const toggleRef = useRef<HTMLButtonElement>(null);
  const prefersReduced = useReducedMotion();

  const closeMenu = useCallback(() => {
    setMenuOpen(false);
    toggleRef.current?.focus();
  }, []);

  useEffect(() => {
    const mq = window.matchMedia('(min-width: 68rem)');
    const handleChange = () => {
      if (mq.matches) setMenuOpen(false);
    };
    mq.addEventListener('change', handleChange);
    return () => mq.removeEventListener('change', handleChange);
  }, []);

  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return;
    const elements = TRACKED_SECTION_IDS.map((id) => document.getElementById(id)).filter(
      (node): node is HTMLElement => node !== null,
    );
    if (elements.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        const current = visible[0];
        if (current) {
          const id = current.target.id as (typeof TRACKED_SECTION_IDS)[number];
          setActiveHref(SECTION_TO_NAV[id] ?? '#top');
        }
      },
      { rootMargin: '-22% 0px -58% 0px', threshold: [0, 0.15, 0.4] },
    );

    elements.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);

  return (
    <>
      <header className={styles.headerWrap}>
        <div className={cn(styles.pill, (scrolled || menuOpen) && styles.pillScrolled)}>
          {!prefersReduced && (
            <div
              aria-hidden="true"
              className={styles.progressBar}
              style={{ transform: `scaleX(${scrollProgress})` }}
            />
          )}

          <a
            href="#top"
            className={styles.brand}
            aria-label="WatchmanAI home"
            onClick={(e) => {
              e.preventDefault();
              smoothScrollToAnchor('top');
            }}
          >
            <WatchmanMark size={20} />
            <span className={styles.wordmark}>WatchmanAI</span>
          </a>

          <nav className={styles.desktopNav} aria-label="Primary">
            <ul className={styles.linkList}>
              {PRIMARY_NAV_ITEMS.map((item) => {
                const isActive = activeHref === item.href;
                return (
                  <li key={item.label} className={styles.navItem}>
                    <a
                      href={item.href}
                      className={cn(styles.navLink, isActive && styles.navLinkActive)}
                      aria-current={isActive ? 'true' : undefined}
                      onClick={(e) => {
                        if (!item.external && item.href.startsWith('#')) {
                          e.preventDefault();
                          smoothScrollToAnchor(item.href.slice(1));
                        }
                      }}
                    >
                      <RollingText text={item.label} />
                      {isActive && (
                        <m.span
                          layoutId="header-nav-indicator"
                          className={styles.activeDot}
                          transition={{
                            duration: prefersReduced ? 0 : DURATION.short,
                            ease: EASE_OUT,
                          }}
                        />
                      )}
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>

          <div className={styles.actionGroup}>
            <button
              type="button"
              className={styles.cmdBtn}
              onClick={onOpenCommand}
              aria-label="Open quick search (Command K)"
            >
              <Search size={13} strokeWidth={1.6} aria-hidden="true" />
              <span className={styles.cmdKey}>⌘K</span>
            </button>

            <button
              type="button"
              className={styles.consoleBtn}
              onClick={onOpenConsole}
            >
              <RollingText text="Console" />
            </button>

            <KineticPill
              label="Install free"
              tone="light"
              compact
              ariaLabel="Install WatchmanAI for free"
              onClick={() => smoothScrollToAnchor('docs')}
            />
          </div>

          <div className={styles.mobileControls}>
            <button
              type="button"
              className={styles.mobileConsoleBtn}
              onClick={onOpenConsole}
              aria-label="Open WatchmanAI Console"
            >
              <LayoutDashboard size={15} strokeWidth={1.6} aria-hidden="true" />
            </button>
            <button
              ref={toggleRef}
              type="button"
              className={styles.menuToggle}
              aria-expanded={menuOpen}
              aria-controls={DRAWER_ID}
              aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              onClick={() => setMenuOpen((prev) => !prev)}
            >
              {menuOpen ? (
                <X size={17} strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Menu size={17} strokeWidth={1.6} aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </header>

      <MobileNavDrawer
        id={DRAWER_ID}
        open={menuOpen}
        onClose={closeMenu}
        onOpenConsole={onOpenConsole}
      />
    </>
  );
}
