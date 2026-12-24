/**
 * Shared Motion for React timing and easing tokens.
 * Mirrors --ease-out, --dur-micro, --dur-short, and --dur-long in tokens.css.
 */
export const EASE_OUT = [0.22, 1, 0.36, 1] as const;

export const DURATION = {
  micro: 0.14,
  short: 0.24,
  long: 0.48,
  hero: 0.56,
} as const;

export const STAGGER = {
  tight: 0.04,
  step: 0.06,
} as const;

export const VIEWPORT_ONCE = {
  once: true,
  amount: 'some',
} as const;
