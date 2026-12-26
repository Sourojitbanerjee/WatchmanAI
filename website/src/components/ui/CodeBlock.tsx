import { Check, Copy, AlertCircle } from 'lucide-react';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';
import { cn } from '../../lib/cn';
import { detectLanguage, tokenizeCode } from '../../lib/syntax';
import type { SyntaxLanguage } from '../../lib/syntax';
import styles from './CodeBlock.module.css';

interface CodeBlockProps {
  code: string;
  title?: string | undefined;
  note?: string | undefined;
  language?: SyntaxLanguage | undefined;
  copyable?: boolean | undefined;
  lineNumbers?: boolean | undefined;
  className?: string | undefined;
}

const TOKEN_CLASS_MAP = {
  plain: undefined,
  key: 'tok-key',
  str: 'tok-str',
  num: 'tok-num',
  bool: 'tok-bool',
  comment: 'tok-comment',
  punct: 'tok-punct',
  flag: 'tok-flag',
  header: 'tok-header',
} as const;

/**
 * Accessible syntax-highlighted code/wire/JSON/YAML/CLI surface with clipboard copy
 * and explicit note slot for marking illustrative or sanitized output.
 */
export function CodeBlock({
  code,
  title,
  note,
  language,
  copyable = true,
  lineNumbers = false,
  className,
}: CodeBlockProps) {
  const { status, copy } = useCopyToClipboard();
  const resolvedLang = language ?? detectLanguage(title, code);
  const lines = code.split('\n');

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
          <div className={styles.headerLeft}>
            {resolvedLang !== 'plain' && (
              <span className={styles.langTag}>{resolvedLang}</span>
            )}
            <span className={styles.title}>{title ?? ''}</span>
          </div>
          {copyable && (
            <button
              type="button"
              className={cn(styles.copyButton, status === 'copied' && styles.copyButtonDone)}
              onClick={() => void copy(code)}
              aria-label={title ? `Copy ${title}` : 'Copy code snippet'}
            >
              {status === 'copied' ? (
                <Check size={13} strokeWidth={1.75} aria-hidden="true" />
              ) : status === 'failed' ? (
                <AlertCircle size={13} strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <Copy size={13} strokeWidth={1.5} aria-hidden="true" />
              )}
              <span>{label}</span>
            </button>
          )}
        </div>
      )}
      <pre className={cn(styles.pre, lineNumbers && styles.preNumbered)}>
        <code>
          {lineNumbers
            ? lines.map((line, lineIdx) => (
                <span key={lineIdx} className={styles.codeLine}>
                  <span className={styles.lineNum} aria-hidden="true">
                    {lineIdx + 1}
                  </span>
                  <span className={styles.lineContent}>
                    {tokenizeCode(line, resolvedLang).map((tok, tokIdx) => {
                      const cls = TOKEN_CLASS_MAP[tok.kind];
                      return cls ? (
                        <span key={tokIdx} className={cls}>
                          {tok.value}
                        </span>
                      ) : (
                        tok.value
                      );
                    })}
                  </span>
                </span>
              ))
            : tokenizeCode(code, resolvedLang).map((tok, tokIdx) => {
                const cls = TOKEN_CLASS_MAP[tok.kind];
                return cls ? (
                  <span key={tokIdx} className={cls}>
                    {tok.value}
                  </span>
                ) : (
                  tok.value
                );
              })}
        </code>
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
