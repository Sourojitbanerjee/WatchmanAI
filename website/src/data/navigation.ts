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
    label: 'Stack',
    href: '#v02',
    external: false,
  },
  {
    label: 'Walkthrough',
    href: '#demo',
    external: false,
  },
  {
    label: 'Architecture',
    href: '#architecture',
    external: false,
  },
  {
    label: 'Coverage',
    href: '#capabilities',
    external: false,
  },
  {
    label: 'Evidence',
    href: '#evidence',
    external: false,
  },
  {
    label: 'Install',
    href: '#docs',
    external: false,
  },
];
