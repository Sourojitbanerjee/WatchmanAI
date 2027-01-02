interface WatchmanMarkProps {
  size?: number | undefined;
  label?: string | undefined;
  className?: string | undefined;
}

/**
 * Watchman hexagonal optical-shield mark echoing the anodized titanium prism monolith.
 * Flat geometric outer shield paired with a single refracted prism core seam.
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
        d="M12 2.25 20.5 7.1v9.8L12 21.75 3.5 16.9V7.1L12 2.25Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M12 6.2 16.8 9v6L12 17.8 7.2 15V9L12 6.2Z"
        fill="var(--color-accent)"
        fillOpacity="0.18"
        stroke="var(--color-accent)"
        strokeWidth="1.35"
        strokeLinejoin="round"
      />
      <line
        x1="12"
        y1="6.4"
        x2="12"
        y2="17.6"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeOpacity="0.85"
      />
    </svg>
  );
}
