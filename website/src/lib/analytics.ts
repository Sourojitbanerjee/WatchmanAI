declare global {
  interface Window {
    dataLayer?: unknown[];
    gtag?: (...args: unknown[]) => void;
  }
}

const GA_ID_PATTERN = /^G-[A-Z0-9]{6,20}$/;

function getMeasurementId(): string | undefined {
  const raw = import.meta.env.VITE_GA_MEASUREMENT_ID?.trim().toUpperCase();
  if (!raw || !GA_ID_PATTERN.test(raw)) return undefined;
  return raw;
}

function isDoNotTrackEnabled(): boolean {
  if (typeof navigator === 'undefined') return true;
  return navigator.doNotTrack === '1';
}

export function isAnalyticsEnabled(): boolean {
  return Boolean(getMeasurementId()) && !isDoNotTrackEnabled();
}

let initialized = false;

/**
 * Loads GA4 only when VITE_GA_MEASUREMENT_ID is explicitly set and the user
 * has not enabled Do Not Track. Zero requests or cookies are made otherwise.
 */
export function initAnalytics(): boolean {
  if (initialized) return isAnalyticsEnabled();
  const id = getMeasurementId();
  if (!id || isDoNotTrackEnabled()) return false;

  initialized = true;
  window.dataLayer = window.dataLayer ?? [];
  window.gtag = function gtag(...args: unknown[]) {
    window.dataLayer?.push(args);
  };

  window.gtag('js', new Date());
  window.gtag('config', id, {
    send_page_view: false,
    allow_google_signals: false,
    allow_ad_personalization_signals: false,
  });

  const existing = document.head.querySelector(`script[data-ga-id="${id}"]`);
  if (!existing) {
    const script = document.createElement('script');
    script.async = true;
    script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(id)}`;
    script.dataset.gaId = id;
    document.head.appendChild(script);
  }

  return true;
}

export function trackPageView(path: string, title: string): void {
  if (!initialized || typeof window.gtag !== 'function') return;
  window.gtag('event', 'page_view', {
    page_path: path,
    page_title: title,
    page_location: `${window.location.origin}${path}`,
  });
}
