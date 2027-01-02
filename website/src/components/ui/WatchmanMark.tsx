interface WatchmanMarkProps {
  size?: number | undefined;
  label?: string | undefined;
  className?: string | undefined;
  tone?: 'auto' | 'light' | 'dark' | 'blue' | undefined;
}

/**
 * WatchmanAI anodized titanium hexagonal shield mark.
 * Pure monochrome precision — zero garish color fills.
 */
export function WatchmanMark({
  size = 24,
  label,
  className,
  tone = 'auto',
}: WatchmanMarkProps) {
  const isDecorative = !label;
  const isLightTile = tone === 'light';
  const tileFill = isLightTile ? '#f5f5f7' : '#0f0f12';
  const tileStroke = isLightTile ? 'rgba(0, 0, 0, 0.12)' : 'rgba(255, 255, 255, 0.18)';
  const strokeColor = isLightTile ? '#0a0a0c' : '#f5f5f7';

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
      <rect
        x="0.5"
        y="0.5"
        width="27"
        height="27"
        rx="6.5"
        fill={tileFill}
        stroke={tileStroke}
      />
      <path
        d="M14 5 21.8 9.5v9L14 23 6.2 18.5v-9L14 5Z"
        stroke={strokeColor}
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M14 9.5 18 11.8v4.4L14 18.5l-4-2.3v-4.4L14 9.5Z"
        fill={strokeColor}
        fillOpacity="0.16"
        stroke={strokeColor}
        strokeWidth="1.15"
        strokeLinejoin="round"
      />
      <line x1="14" y1="9.6" x2="14" y2="18.4" stroke={strokeColor} strokeWidth="1.25" />
    </svg>
  );
}
