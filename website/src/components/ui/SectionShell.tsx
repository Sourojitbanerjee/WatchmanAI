import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { TextReveal } from './TextReveal';
import styles from './SectionShell.module.css';

export type SectionSurface = 'paper' | 'paper-2' | 'deep';

interface SectionShellProps {
  id: string;
  headingId: string;
  title: string;
  mutedTitle?: string | undefined;
  lead?: string | undefined;
  eyebrow?: string | undefined;
  surface?: SectionSurface | undefined;
  ruleTop?: boolean | undefined;
  tight?: boolean | undefined;
  showSeam?: boolean | undefined;
  className?: string | undefined;
  children: ReactNode;
}

/**
 * Shared Apple/Framer band container featuring pure #000 negative space,
 * optional eyebrow label, and two-tone Display + Muted headline treatment.
 */
export function SectionShell({
  id,
  headingId,
  title,
  mutedTitle,
  lead,
  eyebrow,
  surface = 'paper',
  ruleTop = false,
  tight = false,
  showSeam = false,
  className,
  children,
}: SectionShellProps) {
  const surfaceClass =
    surface === 'paper-2'
      ? 'surface-paper-2'
      : surface === 'deep'
        ? 'surface-deep'
        : 'surface-paper';

  return (
    <section
      id={id}
      aria-labelledby={headingId}
      className={cn(
        surfaceClass,
        tight ? 'section-band-tight' : 'section-band',
        ruleTop && 'section-rule-top',
        className,
      )}
    >
      <div className="container">
        <div className={styles.header}>
          {(showSeam || eyebrow) && (
            <div className={styles.eyebrowRow}>
              {showSeam && <span className={styles.seam} aria-hidden="true" />}
              {eyebrow && <span className={styles.eyebrowText}>{eyebrow}</span>}
            </div>
          )}
          <TextReveal
            as="h2"
            id={headingId}
            text={title}
            mutedSuffix={mutedTitle}
            parallax
          />
          {lead && <p className={styles.lead}>{lead}</p>}
        </div>
        {children}
      </div>
    </section>
  );
}
