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
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const go = (href: string) => {
    setOpen(false);
    smoothScrollToAnchor(href.slice(1));
  };

  return (
    <>
      <header className="wm-nav-wrap">
        <nav className={`wm-nav${scrolled ? ' is-scrolled' : ''}`} aria-label="Primary">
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
            {NAV_LINKS.map((item) => (
              <li key={item.href}>
                <a
                  href={item.href}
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

          <div className="wm-nav-right">
            <button
              type="button"
              className="wm-btn wm-btn-sm wm-btn-ghost"
              onClick={onOpenCommand}
              aria-label="Open command search"
            >
              <Search size={12} strokeWidth={1.8} aria-hidden="true" />
              <span>⌘K</span>
            </button>
            <button type="button" className="wm-btn wm-btn-sm wm-btn-ghost" onClick={onOpenConsole}>
              Console
            </button>
            <button
              type="button"
              className="wm-btn wm-btn-sm wm-btn-primary"
              onClick={() => go('#install')}
            >
              Install free
            </button>
          </div>

          <button
            type="button"
            className="wm-nav-mob-btn"
            aria-expanded={open}
            aria-label={open ? 'Close navigation' : 'Open navigation'}
            onClick={() => setOpen((p) => !p)}
          >
            {open ? <X size={16} strokeWidth={1.8} /> : <Menu size={16} strokeWidth={1.8} />}
          </button>
        </nav>
      </header>

      {open && (
        <div className="wm-mob-drawer" aria-label="Mobile navigation">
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
            className="wm-btn wm-btn-sm wm-btn-ghost"
            style={{ marginTop: '6px' }}
            onClick={() => {
              setOpen(false);
              onOpenConsole();
            }}
          >
            Open Console
          </button>
          <button
            type="button"
            className="wm-btn wm-btn-sm wm-btn-primary"
            onClick={() => go('#install')}
          >
            Install free
          </button>
        </div>
      )}
    </>
  );
}
