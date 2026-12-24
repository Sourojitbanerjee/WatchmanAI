import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { TextReveal } from './TextReveal';
import styles from './SectionShell.module.css';

export type SectionSurface = 'paper' | 'paper-2' | 'deep';

interface SectionShellProps {
  id: string;
  headingId: string;
  title: string;
  lead?: string | undefined;
  surface?: SectionSurface | undefined;
  ruleTop?: boolean | undefined;
  tight?: boolean | undefined;
  showSeam?: boolean | undefined;
  className?: string | undefined;
  children: ReactNode;
}

/**
 * Shared responsive band container keeping one consistent max-width, gutter,
 * surface ladder, and heading hierarchy across future website sections.
 */
export function SectionShell({
  id,
  headingId,
  title,
  lead,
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
          {showSeam && (
            <div className={styles.boundaryRule} aria-hidden="true">
              <span className={styles.seam} />
              <span className={styles.seamMuted} />
            </div>
          )}
          <TextReveal as="h2" id={headingId} text={title} />
          {lead && <p className={styles.lead}>{lead}</p>}
        </div>
        {children}
      </div>
    </section>
  );
}
