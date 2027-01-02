import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import { SiteFooter } from './components/layout/SiteFooter';
import { SiteHeader } from './components/layout/SiteHeader';
import { ArchitectureSection } from './components/sections/ArchitectureSection';
import { CapabilitiesSection } from './components/sections/CapabilitiesSection';
import { ClosingSection } from './components/sections/ClosingSection';
import { DocsSection } from './components/sections/DocsSection';
import { EcosystemMarquee } from './components/sections/EcosystemMarquee';
import { EvidenceSection } from './components/sections/EvidenceSection';
import { FaqSection } from './components/sections/FaqSection';
import { FlowFirewallSection } from './components/sections/FlowFirewallSection';
import { HeroSection } from './components/sections/HeroSection';
import { IntegrationsSection } from './components/sections/IntegrationsSection';
import { NetworkSecuritySection } from './components/sections/NetworkSecuritySection';
import { QuantumTrustSection } from './components/sections/QuantumTrustSection';
import { SecurityDemoSection } from './components/sections/SecurityDemoSection';
import { CommandPalette, CurtainTransition, ScrollRail } from './components/ui';
import { initSmoothScroll, prefersReducedMotion, smoothScrollToAnchor } from './lib/gsapEngine';
import type { ConsoleViewId } from './data/consoleData';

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

/**
 * Dual-surface WatchmanAI frontend (v7.0):
 *  - Default route (`/`): Luxury smoked-obsidian experience powered by OGL, Three.js, Lottie, GSAP, Lenis, and Motion.
 *  - Console route (`#/console`): Precision inspection workspace (lazy-loaded).
 *  - Barba-inspired GSAP `CurtainTransition` bridges surface switches cleanly inside React 19.
 */
export function App() {
  const initial = parseHashRoute();
  const [mode, setMode] = useState<'site' | 'console'>(initial.mode);
  const [consoleView, setConsoleView] = useState<ConsoleViewId>(initial.view);
  const [consoleEventId, setConsoleEventId] = useState<string | undefined>(undefined);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [scrollProgress, setScrollProgress] = useState(0);
  const [transition, setTransition] = useState<{ key: string; label: string }>({
    key: 'init',
    label: 'Watchman',
  });
  const pendingTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pendingTimerRef.current !== null) {
        window.clearTimeout(pendingTimerRef.current);
      }
    };
  }, []);

  const openConsole = useCallback(
    (view: ConsoleViewId = 'overview', eventId?: string) => {
      const swap = () => {
        setMode('console');
        setConsoleView(view);
        setConsoleEventId(eventId);
        window.location.hash = view === 'overview' ? '/console' : `/console/${view}`;
        window.scrollTo({ top: 0 });
      };

      if (mode === 'console' || prefersReducedMotion()) {
        swap();
        return;
      }

      setTransition({ key: `to-console-${Date.now()}`, label: 'Watchman Console' });
      if (pendingTimerRef.current !== null) window.clearTimeout(pendingTimerRef.current);
      pendingTimerRef.current = window.setTimeout(swap, 290);
    },
    [mode],
  );

  const openSite = useCallback(
    (anchor?: string) => {
      const swap = () => {
        setMode('site');
        if (anchor) {
          window.location.hash = anchor;
          window.setTimeout(() => smoothScrollToAnchor(anchor), 50);
        } else {
          window.history.replaceState(null, '', window.location.pathname + window.location.search);
          window.scrollTo({ top: 0 });
        }
      };

      if (mode === 'site' || prefersReducedMotion()) {
        swap();
        return;
      }

      setTransition({ key: `to-site-${Date.now()}`, label: 'Watchman Overview' });
      if (pendingTimerRef.current !== null) window.clearTimeout(pendingTimerRef.current);
      pendingTimerRef.current = window.setTimeout(swap, 290);
    },
    [mode],
  );

  useEffect(() => {
    if (mode !== 'site') return;
    return initSmoothScroll((p) => setScrollProgress(p));
  }, [mode]);

  useEffect(() => {
    const onHash = () => {
      const next = parseHashRoute();
      setMode(next.mode);
      if (next.mode === 'console') {
        setConsoleView(next.view);
      }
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

      <CurtainTransition transitionKey={transition.key} label={transition.label} />

      {mode === 'console' ? (
        <Suspense
          fallback={
            <div
              style={{
                minHeight: '100svh',
                display: 'grid',
                placeItems: 'center',
                backgroundColor: 'var(--color-paper)',
                color: 'var(--color-muted)',
                fontFamily: 'var(--font-mono)',
                fontSize: 'var(--text-meta)',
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
        <>
          <SiteHeader
            scrollProgress={scrollProgress}
            onOpenConsole={() => openConsole('overview')}
            onOpenCommand={() => setCmdOpen(true)}
          />
          <ScrollRail progress={scrollProgress} />
          <main id="main-content">
            <HeroSection onOpenConsole={() => openConsole('overview')} />
            <EcosystemMarquee />
            <FlowFirewallSection />
            <QuantumTrustSection />
            <SecurityDemoSection />
            <ArchitectureSection />
            <CapabilitiesSection />
            <NetworkSecuritySection />
            <EvidenceSection />
            <IntegrationsSection />
            <FaqSection />
            <DocsSection />
            <ClosingSection onOpenConsole={() => openConsole('overview')} />
          </main>
          <SiteFooter
            scrollProgress={scrollProgress}
            onOpenConsole={() => openConsole('overview')}
          />
        </>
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
