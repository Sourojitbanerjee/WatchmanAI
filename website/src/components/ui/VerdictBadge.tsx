import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { cn } from '../../lib/cn';
import styles from './VerdictBadge.module.css';

export type VerdictTone = 'allow' | 'warn' | 'block' | 'approve' | 'neutral' | 'accent';

interface VerdictBadgeProps {
  /** Literal Watchman enum, status string, or wire value (e.g. ALLOW, VALID, ssrf_metadata). */
  label: string;
  tone?: VerdictTone | undefined;
  className?: string | undefined;
}

function renderIcon(tone: VerdictTone) {
  const iconProps = { size: 13, strokeWidth: 1.75, className: styles.icon, 'aria-hidden': true as const };
  switch (tone) {
    case 'allow':
      return <CheckCircle2 {...iconProps} />;
    case 'warn':
      return <AlertTriangle {...iconProps} />;
    case 'block':
      return <XCircle {...iconProps} />;
    case 'approve':
      return <ShieldAlert {...iconProps} />;
    case 'accent':
      return <Info {...iconProps} />;
    case 'neutral':
      return <HelpCircle {...iconProps} />;
  }
}

/**
 * Semantic decision/verification badge pairing colour with icon shape and literal enum text
 * so status is never communicated by colour alone.
 */
export function VerdictBadge({ label, tone = 'neutral', className }: VerdictBadgeProps) {
  return (
    <span className={cn(styles.badge, styles[tone], className)}>
      {renderIcon(tone)}
      <code className={styles.code}>{label}</code>
    </span>
  );
}
