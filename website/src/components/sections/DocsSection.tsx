import { ArrowUpRight } from 'lucide-react';
import { DOC_GROUPS, QUICK_START_COMMANDS } from '../../data/documentation';
import { CodeBlock, Reveal, SectionShell } from '../ui';
import styles from './DocsSection.module.css';

export function DocsSection() {
  return (
    <SectionShell
      id="docs"
      headingId="docs-heading"
      title="Get running from source."
      lead="Build with Go 1.26 or later (CI uses Go 1.26.12). Every guide below links straight to the matching markdown file in the repository."
      surface="paper-2"
      ruleTop
      showSeam
    >
      <div className={`grid-12 ${styles.layout}`}>
        <Reveal className={styles.commandCol}>
          <CodeBlock
            code={QUICK_START_COMMANDS}
            title="Local build and first checks"
            note="Pre-release source only. No prebuilt release binaries or container registry tags are published yet."
          />
          <p className={styles.caveat}>
            Starting the proxy alone does not capture traffic from other programs on your computer. Point each agent or tool at Watchman’s listen address, or pair it with OS firewall rules.
          </p>
        </Reveal>

        <div className={styles.directoryCol}>
          {DOC_GROUPS.map((group) => (
            <div key={group.title} className={styles.group}>
              <h3 className={styles.groupTitle}>{group.title}</h3>
              <ul className={styles.linkList}>
                {group.links.map((item) => (
                  <li key={item.href} className={styles.linkRow}>
                    <a
                      href={item.href}
                      className={styles.docLink}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <span className={styles.linkMeta}>
                        <span className={styles.linkLabel}>{item.label}</span>
                        <span className={styles.linkDetail}>{item.detail}</span>
                      </span>
                      <ArrowUpRight
                        size={15}
                        strokeWidth={1.5}
                        className={styles.arrow}
                        aria-hidden="true"
                      />
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>
    </SectionShell>
  );
}
