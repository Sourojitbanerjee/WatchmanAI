import { useEffect, useState } from 'react';
import { Menu, Search, X } from 'lucide-react';
import { WatchmanMark } from '../components/ui/WatchmanMark';
import { smoothScrollToAnchor } from '../lib/gsapEngine';
import { NAV_LINKS } from './data';

interface NavbarProps {
  onOpenConsole: () => void;
  onOpenCommand: () => void;
}

export function Navbar({ onOpenConsole, onOpenCommand }: NavbarProps) {
  const [onLight, setOnLight] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    const update = () => {
      const hero = document.getElementById('top');
      const sec = document.getElementById('security');
      const cta = document.getElementById('get-started');
      const y = window.scrollY + 48;
      const inHero = hero ? y < hero.offsetTop + hero.offsetHeight - 180 : false;
      const inSec = sec ? y >= sec.offsetTop && y < sec.offsetTop + sec.offsetHeight : false;
      const inCta = cta ? y >= cta.offsetTop : false;
      setOnLight(!inHero && !inSec && !inCta);
    };
    update();
    window.addEventListener('scroll', update, { passive: true });
    window.addEventListener('resize', update);
    return () => {
      window.removeEventListener('scroll', update);
      window.removeEventListener('resize', update);
    };
  }, []);

  const go = (href: string) => {
    setMobileOpen(false);
    smoothScrollToAnchor(href.slice(1));
  };

  return (
    <>
      <header className="wm-nav-outer">
        <nav className={`wm-nav${onLight ? ' is-light' : ''}`} aria-label="Primary">
          <a
            href="#top"
            className="wm-nav-brand"
            aria-label="WatchmanAI home"
            onClick={(e) => {
              e.preventDefault();
              go('#top');
            }}
          >
            <WatchmanMark size={26} tone="blue" />
            <span>WatchmanAI</span>
          </a>

          <ul className="wm-nav-links">
            {NAV_LINKS.map((item) => (
              <li key={item.href}>
                <a
                  href={item.href}
                  className="wm-nav-link"
                  onClick={(e) => {
                    e.preventDefault();
                    go(item.href);
                  }}
                >
                  {item.label}
                </a>
              </li>
            ))}
          </ul>

          <div className="wm-nav-actions">
            <button
              type="button"
              className="wm-nav-ghost"
              onClick={onOpenCommand}
              aria-label="Search commands (Command K)"
            >
              <Search size={13} strokeWidth={1.7} aria-hidden="true" />
              <span>⌘K</span>
            </button>
            <button type="button" className="wm-nav-ghost" onClick={onOpenConsole}>
              Console
            </button>
            <button
              type="button"
              className={`wm-btn wm-btn-sm ${onLight ? 'wm-btn-blue-solid' : 'wm-btn-blue'}`}
              onClick={() => go('#install')}
            >
              Install free
            </button>
          </div>

          <button
            type="button"
            className="wm-nav-mobile-toggle"
            aria-expanded={mobileOpen}
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            onClick={() => setMobileOpen((p) => !p)}
          >
            {mobileOpen ? <X size={17} strokeWidth={1.7} /> : <Menu size={17} strokeWidth={1.7} />}
          </button>
        </nav>
      </header>

      {mobileOpen && (
        <div className="wm-mobile-sheet" aria-label="Mobile navigation">
          {NAV_LINKS.map((item) => (
            <a
              key={item.href}
              href={item.href}
              onClick={(e) => {
                e.preventDefault();
                go(item.href);
              }}
            >
              {item.label}
            </a>
          ))}
          <button
            type="button"
            className="wm-btn wm-btn-light"
            onClick={() => {
              setMobileOpen(false);
              onOpenConsole();
            }}
          >
            Open Console
          </button>
          <button
            type="button"
            className="wm-btn wm-btn-blue-solid"
            onClick={() => go('#install')}
          >
            Install free
          </button>
        </div>
      )}
    </>
  );
}
