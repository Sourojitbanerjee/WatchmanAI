import { useEffect, useState } from 'react';
import { AnimatePresence, m } from 'motion/react';
import { Menu, X } from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';
import { smoothScrollToAnchor } from '../lib/gsapEngine';
import { NAV_LINKS, REPO_URL } from './data';

function GitHubIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.65 7.65 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
    </svg>
  );
}

const SECTION_IDS = NAV_LINKS.map((item) => item.href.slice(1));

export function Navbar() {
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  // Deterministic scroll-spy so the morphing glass pill stays strictly synced
  // from hero (null) -> Product -> Workflows -> Features -> Security -> FAQ/Docs.
  useEffect(() => {
    let raf = 0;
    const sync = () => {
      raf = 0;
      setScrolled(window.scrollY > 40);
      const marker = window.innerHeight * 0.34;
      let current: string | null = null;
      for (const id of SECTION_IDS) {
        if (id === 'docs') continue; // Shares the same section row as #faq
        const el = document.getElementById(id);
        if (!el) continue;
        if (el.getBoundingClientRect().top <= marker) {
          current = id;
        }
      }
      // At bottom of page, highlight the last reachable section (FAQ/Docs)
      if (window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 48) {
        current = 'faq';
      }
      setActiveId(current);
    };

    const onScroll = () => {
      if (raf) return;
      raf = window.requestAnimationFrame(sync);
    };

    sync();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      if (raf) window.cancelAnimationFrame(raf);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open]);

  const go = (href: string) => {
    setOpen(false);
    const id = href.slice(1);
    setActiveId(id === 'top' ? null : id);
    smoothScrollToAnchor(id);
  };

  const indicatorId = hoveredId ?? activeId;

  return (
    <>
      <AnimatePresence>
        {open && (
          <m.button
            key="wm-nav-scrim"
            type="button"
            className="wm-nav-scrim"
            aria-label="Close navigation menu"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={() => setOpen(false)}
          />
        )}
      </AnimatePresence>

      <header className="wm-nav-wrap">
        <nav
          className={`wm-nav${scrolled ? ' is-scrolled' : ''}${open ? ' is-open' : ''}`}
          aria-label="Primary"
        >
          <div className="wm-nav-bar">
            <a
              href="#top"
              className="wm-nav-brand"
              aria-label="WatchmanAI home"
              onClick={(e) => {
                e.preventDefault();
                go('#top');
              }}
            >
              <WatchmanMark size={24} tone="dark" />
              <span>WatchmanAI</span>
            </a>

            <ul className="wm-nav-links">
              {NAV_LINKS.map((item) => {
                const id = item.href.slice(1);
                const isHighlighted = indicatorId === id;
                const isActive = activeId === id;
                return (
                  <li key={item.href}>
                    <a
                      href={item.href}
                      className={isActive ? 'is-active' : undefined}
                      onMouseEnter={() => setHoveredId(id)}
                      onMouseLeave={() => setHoveredId((prev) => (prev === id ? null : prev))}
                      onFocus={() => setHoveredId(id)}
                      onBlur={() => setHoveredId((prev) => (prev === id ? null : prev))}
                      onClick={(e) => {
                        e.preventDefault();
                        go(item.href);
                      }}
                    >
                      {isHighlighted && (
                        <m.span
                          layoutId="wm-nav-morph-pill"
                          className="wm-nav-morph-pill"
                          aria-hidden="true"
                          transition={{ type: 'spring', stiffness: 440, damping: 34, mass: 0.65 }}
                        />
                      )}
                      <span className="wm-nav-link-label">{item.label}</span>
                    </a>
                  </li>
                );
              })}
            </ul>

            <div className="wm-nav-right">
              <a
                href={REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="wm-btn wm-btn-sm wm-btn-ghost"
              >
                <GitHubIcon />
                <span>GitHub</span>
              </a>
              <button
                type="button"
                className="wm-btn wm-btn-sm wm-btn-primary"
                onClick={() => go('#install')}
              >
                Install
              </button>
            </div>

            <button
              type="button"
              className="wm-nav-mob-btn"
              aria-expanded={open}
              aria-controls="wm-nav-morph-panel"
              aria-label={open ? 'Close navigation' : 'Open navigation'}
              onClick={() => setOpen((p) => !p)}
            >
              <span className={`wm-mob-icon${open ? ' is-open' : ''}`} aria-hidden="true">
                {open ? <X size={16} strokeWidth={1.8} /> : <Menu size={16} strokeWidth={1.8} />}
              </span>
            </button>
          </div>

          {/* In-place morphing mobile expansion inside the same obsidian capsule */}
          <AnimatePresence initial={false}>
            {open && (
              <m.div
                id="wm-nav-morph-panel"
                className="wm-nav-morph-panel"
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
              >
                <div className="wm-nav-morph-inner">
                  {NAV_LINKS.map((item, idx) => (
                    <m.a
                      key={item.href}
                      href={item.href}
                      initial={{ opacity: 0, y: -6 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.22, delay: idx * 0.03, ease: [0.22, 1, 0.36, 1] }}
                      className={activeId === item.href.slice(1) ? 'is-active' : undefined}
                      onClick={(e) => {
                        e.preventDefault();
                        go(item.href);
                      }}
                    >
                      {item.label}
                    </m.a>
                  ))}
                  <div className="wm-nav-morph-actions">
                    <a
                      href={REPO_URL}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="wm-btn wm-btn-sm wm-btn-ghost"
                      onClick={() => setOpen(false)}
                    >
                      <GitHubIcon />
                      <span>GitHub</span>
                    </a>
                    <button
                      type="button"
                      className="wm-btn wm-btn-sm wm-btn-primary"
                      onClick={() => go('#install')}
                    >
                      Install
                    </button>
                  </div>
                </div>
              </m.div>
            )}
          </AnimatePresence>
        </nav>
      </header>
    </>
  );
}
