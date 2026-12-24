import { SiteFooter } from './components/layout/SiteFooter';
import { SiteHeader } from './components/layout/SiteHeader';
import { ArchitectureSection } from './components/sections/ArchitectureSection';
import { CapabilitiesSection } from './components/sections/CapabilitiesSection';
import { ClosingSection } from './components/sections/ClosingSection';
import { DocsSection } from './components/sections/DocsSection';
import { EvidenceSection } from './components/sections/EvidenceSection';
import { HeroSection } from './components/sections/HeroSection';
import { IntegrationsSection } from './components/sections/IntegrationsSection';
import { NetworkSecuritySection } from './components/sections/NetworkSecuritySection';
import { SecurityDemoSection } from './components/sections/SecurityDemoSection';

/**
 * Stage G complete surface: smoked-graphite material language, restrained Liquid Glass,
 * human-centred writing, unified motion language, Docs, Closing CTA, and Footer.
 */
export function App() {
  return (
    <>
      <a className="skip-link" href="#main-content">
        Skip to content
      </a>
      <SiteHeader />
      <main id="main-content">
        <HeroSection />
        <SecurityDemoSection />
        <ArchitectureSection />
        <CapabilitiesSection />
        <NetworkSecuritySection />
        <EvidenceSection />
        <IntegrationsSection />
        <DocsSection />
        <ClosingSection />
      </main>
      <SiteFooter />
    </>
  );
}
