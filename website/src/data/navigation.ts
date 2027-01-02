export interface NavItem {
  readonly label: string;
  readonly href: string;
  readonly external: boolean;
}

export const REPO_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI';
export const RELEASE_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI/releases/tag/v0.2.0';
export const DOCS_URL = 'https://github.com/Sourojitbanerjee/WatchmanAI/tree/main/docs';

export const PRIMARY_NAV_ITEMS: readonly NavItem[] = [
  {
    label: 'Protection',
    href: '#firewall-flow',
    external: false,
  },
  {
    label: 'How it works',
    href: '#demo',
    external: false,
  },
  {
    label: 'Security',
    href: '#v02',
    external: false,
  },
  {
    label: 'Coverage',
    href: '#capabilities',
    external: false,
  },
  {
    label: 'FAQ',
    href: '#faq',
    external: false,
  },
  {
    label: 'Docs',
    href: '#docs',
    external: false,
  },
];
