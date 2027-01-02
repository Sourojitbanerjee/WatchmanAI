import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Self-hosted WatchmanAI typography stack:
 * - Satoshi (400 / 500 / 700, ITF Free Font License, /public/fonts): display, UI & all card typography
 * - Inter Variable w/ opsz: optical fallback
 * - Geist Mono Variable: strictly for CLI commands, HTTP headers, and hash digests
 */
import './styles/tokens.css';

import '@fontsource-variable/inter/opsz.css';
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
