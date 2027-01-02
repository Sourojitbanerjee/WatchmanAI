interface WatchmanMarkProps {
  size?: number | undefined;
  label?: string | undefined;
  className?: string | undefined;
  tone?: 'auto' | 'light' | 'dark' | 'blue' | undefined;
}

/**
 * WatchmanAI geometric hexagonal shield mark.
 * Supports adaptive light/dark/electric-blue surfaces cleanly.
 */
export function WatchmanMark({
  size = 24,
  label,
  className,
  tone = 'auto',
}: WatchmanMarkProps) {
  const isDecorative = !label;
  const tileFill =
    tone === 'blue'
      ? '#004ecc'
      : tone === 'light'
        ? '#0b1022'
        : tone === 'dark'
          ? '#1a66ff'
          : 'var(--wm-mark-bg, #004ecc)';
  const strokeColor = '#ffffff';

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 28 28"
      fill="none"
      className={className}
      aria-hidden={isDecorative ? true : undefined}
      role={isDecorative ? undefined : 'img'}
      aria-label={label}
    >
      <rect width="28" height="28" rx="7" fill={tileFill} />
      <path
        d="M14 5 21.8 9.5v9L14 23 6.2 18.5v-9L14 5Z"
        stroke={strokeColor}
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M14 9.5 18 11.8v4.4L14 18.5l-4-2.3v-4.4L14 9.5Z"
        fill={strokeColor}
        fillOpacity="0.22"
        stroke={strokeColor}
        strokeWidth="1.2"
        strokeLinejoin="round"
      />
      <line x1="14" y1="9.6" x2="14" y2="18.4" stroke={strokeColor} strokeWidth="1.4" />
    </svg>
  );
}
