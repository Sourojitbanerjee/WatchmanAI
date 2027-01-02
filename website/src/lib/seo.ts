import type { ConsoleViewId } from '../data/consoleData';

export interface PageMeta {
  readonly title: string;
  readonly description: string;
  readonly path: string;
}

export const SITE_META: PageMeta = {
  title: 'WatchmanAI — Open-Source Firewall for AI Agents',
  description:
    'Keep AI agents from leaking API keys, hitting private networks, or running risky tools. Free Apache-2.0 firewall for Claude Code, Cursor, and MCP servers.',
  path: '/',
};

export const CONSOLE_PAGE_META: Readonly<Record<ConsoleViewId, PageMeta>> = {
  overview: {
    title: 'Console Overview — WatchmanAI',
    description:
      'Explore the WatchmanAI local console preview showing recent agent checks, block totals, active safeguards, and quick diagnostics.',
    path: '/#/console',
  },
  events: {
    title: 'Activity Log & Decisions — WatchmanAI Console',
    description:
      'Browse sample HTTP, WebSocket, and MCP request decisions with exact block reasons, redacted snippets, and signed receipt previews.',
    path: '/#/console/events',
  },
  policies: {
    title: 'Security Rules & Presets — WatchmanAI Console',
    description:
      'Compare WatchmanAI YAML security presets, safety-floor protections, SSRF rules, and approval requirements before deploying locally.',
    path: '/#/console/policies',
  },
  agents: {
    title: 'Connected Agents & Sessions — WatchmanAI Console',
    description:
      'Inspect active agent transports, network isolation settings, and stdio, SSE, WebSocket, or MCP session coverage.',
    path: '/#/console/agents',
  },
  evidence: {
    title: 'Signed Evidence & Receipts — WatchmanAI Console',
    description:
      'Verify hash-chained receipts, Merkle proofs, and tamper-evident audit entries offline without sending data to a cloud service.',
    path: '/#/console/evidence',
  },
  remote: {
    title: 'Log Exports & Remote Sinks — WatchmanAI Console',
    description:
      'Review OpenTelemetry, Prometheus, Syslog, Splunk, Elastic, and remote evidence sink options for WatchmanAI deployments.',
    path: '/#/console/remote',
  },
  config: {
    title: 'Configuration Explorer — WatchmanAI Console',
    description:
      'Inspect validated WatchmanAI settings for sandboxing, TLS interception, archive peeling, budgets, and MCP tool integrity.',
    path: '/#/console/config',
  },
  system: {
    title: 'System Health & Platform Support — WatchmanAI Console',
    description:
      'Check platform isolation support across Linux Landlock/seccomp, macOS Seatbelt, and Windows JobObjects, plus known open limits.',
    path: '/#/console/system',
  },
};

function upsertMeta(selector: string, attr: 'name' | 'property', key: string, content: string): void {
  let el = document.head.querySelector<HTMLMetaElement>(selector);
  if (!el) {
    el = document.createElement('meta');
    el.setAttribute(attr, key);
    document.head.appendChild(el);
  }
  el.setAttribute('content', content);
}

export function getPageMeta(mode: 'site' | 'console', view: ConsoleViewId): PageMeta {
  return mode === 'console' ? CONSOLE_PAGE_META[view] : SITE_META;
}

export function applyPageSeo(mode: 'site' | 'console', view: ConsoleViewId): PageMeta {
  const meta = getPageMeta(mode, view);
  document.title = meta.title;

  upsertMeta('meta[name="description"]', 'name', 'description', meta.description);
  upsertMeta('meta[property="og:title"]', 'property', 'og:title', meta.title);
  upsertMeta('meta[property="og:description"]', 'property', 'og:description', meta.description);
  upsertMeta('meta[name="twitter:title"]', 'name', 'twitter:title', meta.title);
  upsertMeta('meta[name="twitter:description"]', 'name', 'twitter:description', meta.description);

  const rawSiteUrl = import.meta.env.VITE_SITE_URL?.trim().replace(/\/+$/, '');
  if (rawSiteUrl && /^https?:\/\//i.test(rawSiteUrl)) {
    const canonicalHref = mode === 'site' ? `${rawSiteUrl}/` : `${rawSiteUrl}${meta.path}`;
    let link = document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]');
    if (!link) {
      link = document.createElement('link');
      link.setAttribute('rel', 'canonical');
      document.head.appendChild(link);
    }
    link.setAttribute('href', canonicalHref);
    upsertMeta('meta[property="og:url"]', 'property', 'og:url', canonicalHref);
  }

  return meta;
}
