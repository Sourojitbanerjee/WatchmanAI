import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from '../../lib/cn';
import styles from './GlassSurface.module.css';

export type GlassVariant = 'panel' | 'inspector' | 'nav';

interface GlassSurfaceProps extends HTMLAttributes<HTMLDivElement> {
  variant?: GlassVariant | undefined;
  children: ReactNode;
}

/**
 * Selective translucent surface reserved strictly for the 3 functional layers:
 * scrolled navigation, hero boundary preview frame, and interactive inspector.
 */
export function GlassSurface({
  variant = 'panel',
  className,
  children,
  ...rest
}: GlassSurfaceProps) {
  return (
    <div
      className={cn(
        styles.glass,
        variant === 'inspector' && styles.inspector,
        variant === 'nav' && styles.nav,
        className,
      )}
      {...rest}
    >
      {children}
    </div>
  );
}
