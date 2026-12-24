import { useCallback, useEffect, useRef, useState } from 'react';
import { Menu, X } from 'lucide-react';
import { PRIMARY_NAV_ITEMS, REPO_URL } from '../../data/navigation';
import { useScrolled } from '../../hooks/useScrolled';
import { cn } from '../../lib/cn';
import { Button, WatchmanMark } from '../ui';
import { MobileNavDrawer } from './MobileNavDrawer';
import styles from './SiteHeader.module.css';

const DRAWER_ID = 'watchman-mobile-nav';
const TRACKED_SECTION_IDS = ['top', 'demo', 'architecture', 'capabilities', 'docs'] as const;

export function SiteHeader() {
  const scrolled = useScrolled(12);
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeHref, setActiveHref] = useState('#top');
  const toggleRef = useRef<HTMLButtonElement>(null);

  const closeMenu = useCallback(() => {
    setMenuOpen(false);
    toggleRef.current?.focus();
  }, []);

  useEffect(() => {
    const mq = window.matchMedia('(min-width: 60rem)');
    const handleChange = () => {
      if (mq.matches) {
        setMenuOpen(false);
      }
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
          setActiveHref(`#${current.target.id}`);
        }
      },
      { rootMargin: '-25% 0px -55% 0px', threshold: [0, 0.2, 0.5] },
    );

    elements.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);

  return (
    <>
      <header className={cn(styles.header, (scrolled || menuOpen) && styles.scrolled)}>
        <div className={`container ${styles.inner}`}>
          <a href="#top" className={styles.brand} aria-label="Watchman home">
            <WatchmanMark size={20} />
            <span className={styles.wordmark}>Watchman</span>
          </a>

          <nav className={styles.desktopNav} aria-label="Primary">
            <ul className={styles.linkList}>
              {PRIMARY_NAV_ITEMS.map((item) => (
                <li key={item.label}>
                  <a
                    href={item.href}
                    className={cn(styles.navLink, activeHref === item.href && styles.navLinkActive)}
                    aria-current={activeHref === item.href ? 'true' : undefined}
                    target={item.external ? '_blank' : undefined}
                    rel={item.external ? 'noopener noreferrer' : undefined}
                  >
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
            <Button
              href={REPO_URL}
              variant="secondary"
              size="compact"
              target="_blank"
              rel="noopener noreferrer"
            >
              GitHub
            </Button>
          </nav>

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
              <X size={18} strokeWidth={1.5} aria-hidden="true" />
            ) : (
              <Menu size={18} strokeWidth={1.5} aria-hidden="true" />
            )}
          </button>
        </div>
      </header>

      <MobileNavDrawer id={DRAWER_ID} open={menuOpen} onClose={closeMenu} />
    </>
  );
}
