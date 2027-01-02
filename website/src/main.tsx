import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { LazyMotion, MotionConfig, domMax } from 'motion/react';

/* Self-hosted WatchmanAI typography stack (blending Apple SF Pro / t3.codes precision):
 * - Native -apple-system (SF Pro) -> self-hosted Inter Variable w/ opsz -> Satoshi fallback
 * - Native SF Mono / ui-monospace -> self-hosted Geist Mono Variable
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
