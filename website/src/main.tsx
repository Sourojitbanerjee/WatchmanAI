import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Clean-slate typography stack:
 * - Geist Variable: crisp Swiss-geometric display & UI sans
 * - Geist Mono Variable: engineered monospace for code, headers, and receipts
 */
import './styles/tokens.css';

import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';

import './styles/base.css';
import './styles/layout.css';
import './site/site.css';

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
