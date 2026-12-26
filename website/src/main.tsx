import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Self-hosted variable fonts (Watchman v7.2 — Apple × OpenSRE Typography):
 * - Inter Tight Variable: compressed optical display face (closest open-source match to Apple SF Pro Display)
 * - Inter Variable w/ opsz: neutral, ultra-legible body & UI chrome with optical sizing
 * - JetBrains Mono Variable: OpenSRE-grade engineered monospace for code, hashes & tabular telemetry
 */
import './styles/tokens.css';

import '@fontsource-variable/inter-tight';
import '@fontsource-variable/inter/opsz.css';
import '@fontsource-variable/jetbrains-mono';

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
