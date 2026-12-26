import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Self-hosted variable fonts: Geist Variable (display), Inter Variable w/ opsz (body/UI), Geist Mono Variable (code) */
import './styles/tokens.css';

import '@fontsource-variable/geist';
import '@fontsource-variable/inter/opsz.css';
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
