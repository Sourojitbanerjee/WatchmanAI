import { useEffect } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import { PRIMARY_NAV_ITEMS, REPO_URL } from '../../data/navigation';
import { lockPageScroll, smoothScrollToAnchor } from '../../lib/gsapEngine';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { Button } from '../ui';
import styles from './MobileNavDrawer.module.css';

interface MobileNavDrawerProps {
  id: string;
  open: boolean;
  onClose: () => void;
  onOpenConsole?: () => void;
}

export function MobileNavDrawer({ id, open, onClose, onOpenConsole }: MobileNavDrawerProps) {
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    if (!open) return;
    const unlock = lockPageScroll();

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      unlock();
    };
  }, [open, onClose]);

  const panelMotion = prefersReduced
    ? { initial: { opacity: 1 }, animate: { opacity: 1 }, exit: { opacity: 0 } }
    : {
        initial: { opacity: 0, y: -8 },
        animate: { opacity: 1, y: 0 },
        exit: { opacity: 0, y: -6 },
      };

  return (
    <AnimatePresence>
      {open && (
        <>
          <m.div
            key="nav-backdrop"
            className={styles.backdrop}
            aria-hidden="true"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
            onClick={onClose}
          />
          <m.nav
            key="nav-drawer"
            id={id}
            aria-label="Mobile navigation"
            className={styles.drawer}
            {...panelMotion}
            transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
          >
            <div className={`container ${styles.inner}`}>
              <ul className={styles.list}>
                {PRIMARY_NAV_ITEMS.map((item) => (
                  <li key={item.label}>
                    <a
                      href={item.href}
                      className={styles.link}
                      target={item.external ? '_blank' : undefined}
                      rel={item.external ? 'noopener noreferrer' : undefined}
                      onClick={(e) => {
                        if (!item.external && item.href.startsWith('#')) {
                          e.preventDefault();
                          onClose();
                          window.setTimeout(() => smoothScrollToAnchor(item.href.slice(1)), 40);
                        } else {
                          onClose();
                        }
                      }}
                    >
                      {item.label}
                    </a>
                  </li>
                ))}
              </ul>
              <div className={styles.actionRow}>
                {onOpenConsole && (
                  <Button
                    variant="primary"
                    className={styles.fullWidth}
                    onClick={() => {
                      onClose();
                      onOpenConsole();
                    }}
                  >
                    Open Console UI
                  </Button>
                )}
                <Button
                  href={REPO_URL}
                  variant="secondary"
                  className={styles.fullWidth}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={onClose}
                >
                  GitHub repository
                </Button>
              </div>
            </div>
          </m.nav>
        </>
      )}
    </AnimatePresence>
  );
}
