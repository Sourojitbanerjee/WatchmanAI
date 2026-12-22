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
    label: 'Architecture',
    href: '#architecture',
    external: false,
  },
  {
    label: 'Capabilities',
    href: '#capabilities',
    external: false,
  },
  {
    label: 'Integrations',
    href: '#integrations',
    external: false,
  },
  {
    label: 'Docs',
    href: DOCS_URL,
    external: true,
  },
];
