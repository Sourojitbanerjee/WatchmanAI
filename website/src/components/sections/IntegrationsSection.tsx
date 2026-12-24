import {
  EXCLUDED_INTEGRATIONS,
  INTEGRATION_GROUPS,
  MEDIATION_PROTOCOLS,
} from '../../data/integrations';
import { Reveal, SectionShell } from '../ui';
import styles from './IntegrationsSection.module.css';

export function IntegrationsSection() {
  return (
    <SectionShell
      id="integrations"
      headingId="integrations-heading"
      title="What Watchman connects to today."
      lead="Every protocol, exporter, starter policy, and deployment file listed here exists in the repository. No native editor plugins or outside partnerships are claimed."
      surface="paper"
      showSeam
    >
      <div className={styles.protocolsBlock}>
        <h3 className={styles.blockHeading}>Protocols and interfaces</h3>
        <ul className={styles.protocolGrid}>
          {MEDIATION_PROTOCOLS.map((item) => (
            <li key={item.name} className={styles.protocolRow}>
              <span className={styles.protocolName}>{item.name}</span>
              <span className={styles.protocolDetail}>{item.detail}</span>
            </li>
          ))}
        </ul>
      </div>

      <Reveal>
        <div className={styles.groupsGrid}>
          {INTEGRATION_GROUPS.map((group) => (
            <div key={group.id} className={styles.groupCol}>
              <div className={styles.groupHeader}>
                <h3 className={styles.groupTitle}>{group.title}</h3>
                <p className={styles.groupCaveat}>{group.caveat}</p>
              </div>
              <ul className={styles.itemList}>
                {group.items.map((item) => (
                  <li key={item.name} className={styles.itemRow}>
                    <span className={styles.itemName}>{item.name}</span>
                    <span className={styles.itemDetail}>{item.detail}</span>
                  </li>
                ))}
              </ul>
              <a
                href={group.sourceUrl}
                className={styles.sourceLink}
                target="_blank"
                rel="noopener noreferrer"
              >
                {group.sourceLabel}
              </a>
            </div>
          ))}
        </div>
      </Reveal>

      <div className={styles.exclusionsBand}>
        <div>
          <h3 className={styles.exclusionsTitle}>Explicitly not included</h3>
          <p className={styles.exclusionsSub}>
            Gaps worth knowing before you plan a rollout.
          </p>
        </div>
        <ul className={styles.exclusionsGrid}>
          {EXCLUDED_INTEGRATIONS.map((item) => (
            <li key={item.name} className={styles.exclusionRow}>
              <span className={styles.exclusionName}>{item.name}</span>
              <p className={styles.exclusionReason}>{item.reason}</p>
            </li>
          ))}
        </ul>
      </div>
    </SectionShell>
  );
}
