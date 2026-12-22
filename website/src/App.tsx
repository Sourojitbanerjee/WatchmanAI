import { SiteHeader } from './components/layout/SiteHeader';
import { HeroSection } from './components/sections/HeroSection';
import { ArchitectureSection } from './components/sections/ArchitectureSection';
import { CapabilitiesSection } from './components/sections/CapabilitiesSection';
import { NetworkSecuritySection } from './components/sections/NetworkSecuritySection';
import { EvidenceSection } from './components/sections/EvidenceSection';
import { IntegrationsSection } from './components/sections/IntegrationsSection';

/**
 * Stage E scope: preserved Stage D Navigation and Hero plus the five main product sections.
 * Interactive Security Demo (Stage F), Documentation/Closing/Footer (final stages) remain deferred.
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
        <ArchitectureSection />
        <CapabilitiesSection />
        <NetworkSecuritySection />
        <EvidenceSection />
        <IntegrationsSection />
      </main>
    </>
  );
}
