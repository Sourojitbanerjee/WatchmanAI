import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Self-hosted fonts (Watchman v6.0 × Lusion craft):
 * - Geist Variable: crisp Aeonik-class geometric neo-grotesk for display & UI headings (400/500)
 * - Inter Variable w/ opsz: ultra-legible body/UI chrome
 * - IBM Plex Mono (400/500): Lusion's exact technical mono for telemetry, code, tags & crosshairs
 */
import './styles/tokens.css';

import '@fontsource-variable/geist';
import '@fontsource-variable/inter/opsz.css';
import '@fontsource/ibm-plex-mono/latin-400.css';
import '@fontsource/ibm-plex-mono/latin-500.css';
import '@fontsource-variable/geist-mono';

import './styles/base.css';
import './styles/layout.css';

import { App } from './App';

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root container #root not found.');
}

createRoot(rootEl).render(
  <StrictMode>
    <MotionConfig reducedMotion="user">
      <LazyMotion features={domMax} strict>
        <App />
      </LazyMotion>
    </MotionConfig>
  </StrictMode>,
);
