import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Self-hosted fonts (Watchman v8.1 — Obsidian Optical × Modular Clarity):
 * - DM Sans Variable: crisp geometric display & UI sans with tight optical balance
 * - Inter Variable w/ opsz: ultra-legible body fallback for dense tables & docs
 * - IBM Plex Mono (400/500): engineered monospace for commands, headers, and receipts
 */
import './styles/tokens.css';

import '@fontsource-variable/dm-sans';
import '@fontsource-variable/inter/opsz.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';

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
