import { Check, Copy, AlertCircle } from 'lucide-react';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';
import { cn } from '../../lib/cn';
import styles from './CodeBlock.module.css';

interface CodeBlockProps {
  code: string;
  title?: string | undefined;
  note?: string | undefined;
  copyable?: boolean | undefined;
  className?: string | undefined;
}

/**
 * Accessible code/wire/JSON surface with optional clipboard copy and explicit note slot
 * for marking illustrative or sanitized output.
 */
export function CodeBlock({
  code,
  title,
  note,
  copyable = true,
  className,
}: CodeBlockProps) {
  const { status, copy } = useCopyToClipboard();

  const label =
    status === 'copied'
      ? 'Copied'
      : status === 'failed'
        ? 'Copy unavailable'
        : 'Copy';

  return (
    <div className={cn(styles.wrapper, className)}>
      {(title || copyable) && (
        <div className={styles.header}>
          <span className={styles.title}>{title ?? ''}</span>
          {copyable && (
            <button
              type="button"
              className={styles.copyButton}
              onClick={() => void copy(code)}
              aria-label={title ? `Copy ${title}` : 'Copy code snippet'}
            >
              {status === 'copied' ? (
                <Check size={14} strokeWidth={1.5} aria-hidden="true" />
              ) : status === 'failed' ? (
                <AlertCircle size={14} strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <Copy size={14} strokeWidth={1.5} aria-hidden="true" />
              )}
              <span>{label}</span>
            </button>
          )}
        </div>
      )}
      <pre className={styles.pre}>
        <code>{code}</code>
      </pre>
      {note && <div className={styles.note}>{note}</div>}
      <span className={styles.srStatus} aria-live="polite">
        {status === 'copied'
          ? 'Code copied to clipboard.'
          : status === 'failed'
            ? 'Clipboard copy is unavailable in this browser context.'
            : ''}
      </span>
    </div>
  );
}
