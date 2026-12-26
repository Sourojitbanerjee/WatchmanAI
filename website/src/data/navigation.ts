export interface NavItem {
  readonly label: string;
  readonly href: string;
  readonly external: boolean;
}

export const REPO_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI';
export const DOCS_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI/tree/main/docs';

/**
 * Verified navigation destinations.
 * Stage E links Architecture, Capabilities, and Integrations to their live on-page sections;
 * Docs and GitHub point to verified repository paths.
 */
export const PRIMARY_NAV_ITEMS: readonly NavItem[] = [
  {
    label: 'Overview',
    href: '#top',
    external: false,
  },
  {
    label: 'Walkthrough',
    href: '#demo',
    external: false,
  },
  {
    label: 'How it works',
    href: '#architecture',
    external: false,
  },
  {
    label: 'What it covers',
    href: '#capabilities',
    external: false,
  },
  {
    label: 'Evidence',
    href: '#evidence',
    external: false,
  },
  {
    label: 'Docs',
    href: '#docs',
    external: false,
  },
];
