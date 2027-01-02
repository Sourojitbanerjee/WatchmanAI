import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { CommandPalette } from './components/ui';
import { initAnalytics, trackPageView } from './lib/analytics';
import { initSmoothScroll, smoothScrollToAnchor } from './lib/gsapEngine';
import { applyPageSeo } from './lib/seo';
import type { ConsoleViewId } from './data/consoleData';
import { Navbar } from './site/Navbar';
import { Hero } from './site/Hero';
import {
  AnimatedBenchmarkStrip,
  BentoGrid,
  PinnedWorkflows,
  ProductUnveil,
  TrustStrip,
} from './site/ProductSections';
import { ClosingCta, FaqAndDocs, Footer, SecurityBand } from './site/ClosingSections';

const ConsoleApp = lazy(async () => {
  const mod = await import('./components/console/ConsoleApp');
  return { default: mod.ConsoleApp };
});

const CONSOLE_VIEW_IDS: readonly ConsoleViewId[] = [
  'overview',
  'events',
  'policies',
  'agents',
  'evidence',
  'remote',
  'config',
  'system',
];

function parseHashRoute(): { mode: 'site' | 'console'; view: ConsoleViewId } {
  const hash = window.location.hash;
  if (hash.startsWith('#/console')) {
    const seg = hash.replace('#/console', '').replace(/^\/+/, '').split('/')[0] ?? '';
    const view = CONSOLE_VIEW_IDS.includes(seg as ConsoleViewId)
      ? (seg as ConsoleViewId)
      : 'overview';
    return { mode: 'console', view };
  }
  return { mode: 'site', view: 'overview' };
}

export function App() {
  const initial = parseHashRoute();
  const [mode, setMode] = useState<'site' | 'console'>(initial.mode);
  const [consoleView, setConsoleView] = useState<ConsoleViewId>(initial.view);
  const [consoleEventId, setConsoleEventId] = useState<string | undefined>(undefined);
  const [cmdOpen, setCmdOpen] = useState(false);

  const openConsole = useCallback((view: ConsoleViewId = 'overview', eventId?: string) => {
    setMode('console');
    setConsoleView(view);
    setConsoleEventId(eventId);
    window.location.hash = view === 'overview' ? '/console' : `/console/${view}`;
    window.scrollTo({ top: 0 });
  }, []);

  const openSite = useCallback((anchor?: string) => {
    setMode('site');
    if (anchor) {
      window.location.hash = anchor;
      window.setTimeout(() => smoothScrollToAnchor(anchor), 50);
    } else {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
      window.scrollTo({ top: 0 });
    }
  }, []);

  useEffect(() => {
    initAnalytics();
  }, []);

  useEffect(() => {
    const meta = applyPageSeo(mode, consoleView);
    trackPageView(meta.path, meta.title);
  }, [mode, consoleView]);

  useEffect(() => {
    if (mode !== 'site') return;
    return initSmoothScroll();
  }, [mode]);

  useEffect(() => {
    const onHash = () => {
      const next = parseHashRoute();
      setMode(next.mode);
      if (next.mode === 'console') setConsoleView(next.view);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  return (
    <>
      <a className="skip-link" href="#main-content">
        Skip to content
      </a>

      {mode === 'console' ? (
        <Suspense
          fallback={
            <div
              style={{
                minHeight: '100svh',
                display: 'grid',
                placeItems: 'center',
                backgroundColor: '#000000',
                color: '#737373',
                fontFamily: 'ui-monospace, "SF Mono", "Geist Mono Variable", monospace',
                fontSize: '0.75rem',
              }}
            >
              Loading Watchman Console…
            </div>
          }
        >
          <ConsoleApp
            key={`${consoleView}-${consoleEventId ?? 'none'}`}
            initialView={consoleView}
            initialEventId={consoleEventId}
            onExitConsole={() => openSite()}
            onOpenCommand={() => setCmdOpen(true)}
          />
        </Suspense>
      ) : (
        <div className="wm-site">
          <Navbar />
          <main id="main-content" className="wm-curtain-main">
            <Hero onOpenConsole={() => openConsole('overview')} />
            <TrustStrip />
            <AnimatedBenchmarkStrip />
            <ProductUnveil />
            <PinnedWorkflows />
            <BentoGrid />
            <SecurityBand />
            <FaqAndDocs />
            <ClosingCta onOpenConsole={() => openConsole('overview')} />
          </main>
          <Footer onOpenConsole={() => openConsole('overview')} />
        </div>
      )}

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        mode={mode}
        onOpenConsole={openConsole}
        onOpenSite={openSite}
      />
    </>
  );
}
