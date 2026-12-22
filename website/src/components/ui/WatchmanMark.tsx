interface WatchmanMarkProps {
  size?: number | undefined;
  label?: string | undefined;
  className?: string | undefined;
}

/**
 * Watchman flat geometric bracket-gate mark.
 * Represents two boundary brackets enclosing the single guarded seam rule.
 */
export function WatchmanMark({ size = 24, label, className }: WatchmanMarkProps) {
  const isDecorative = !label;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden={isDecorative ? true : undefined}
      role={isDecorative ? undefined : 'img'}
      aria-label={label}
    >
      <path
        d="M8.5 5H4.5v14h4M15.5 5h4v14h-4"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="square"
      />
      <line
        x1="12"
        y1="3.75"
        x2="12"
        y2="20.25"
        stroke="var(--color-accent)"
        strokeWidth="1.5"
      />
    </svg>
  );
}
