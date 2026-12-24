import { Fragment, useState } from 'react';
import { ArrowRight, RotateCcw, Unlink2 } from 'lucide-react';
import {
  EXAMPLE_CHAIN_RECORDS,
  REMOTE_ASSURANCE_LEVELS,
  VERIFICATION_STATUSES,
} from '../../data/evidence';
import { cn } from '../../lib/cn';
import { Reveal, TextReveal, VerdictBadge } from '../ui';
import styles from './EvidenceSection.module.css';

export function EvidenceSection() {
  const [tampered, setTampered] = useState(false);

  return (
    <section
      id="evidence"
      data-surface="archival"
      aria-labelledby="evidence-heading"
      className={styles.section}
    >
      <div className="container">
        <div className={styles.header}>
          <div className={styles.boundaryRule} aria-hidden="true">
            <span className={styles.seam} />
            <span className={styles.seamMuted} />
          </div>
          <TextReveal as="h2" id="evidence-heading" text="Records you can check offline." />
          <p className={styles.lead}>
            Every decision writes a redacted receipt to a linked, append-only log. Add optional Ed25519 signing and checkpoints so reviewers can tell whether anything changed later.
          </p>
        </div>

        <Reveal>
          <div className={styles.chainCard}>
            <div className={styles.chainToolbar}>
              <div className={styles.exampleLabelWrap}>
                <span className={styles.exampleTitle}>
                  Flight-recorder chain structure (illustrative example)
                </span>
                <span className={styles.exampleDisclaimer}>
                  Placeholder labels only. Not real SHA-256 hashes, Ed25519 signatures, or live verification output.
                </span>
              </div>

              <div className={styles.chainActions}>
                <span
                  className={cn(styles.chainState, tampered && styles.chainStateBroken)}
                  aria-live="polite"
                >
                  {tampered
                    ? 'Example break: seq 2 digest and seq 3 link mismatched'
                    : 'Example state: links intact'}
                </span>
                <button
                  type="button"
                  className={styles.tamperButton}
                  aria-pressed={tampered}
                  onClick={() => setTampered((prev) => !prev)}
                >
                  {tampered ? (
                    <>
                      <RotateCcw size={14} strokeWidth={1.5} aria-hidden="true" />
                      <span>Restore example</span>
                    </>
                  ) : (
                    <>
                      <Unlink2 size={14} strokeWidth={1.5} aria-hidden="true" />
                      <span>Simulate edit on seq 2</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            <div className={styles.chainGrid}>
              {EXAMPLE_CHAIN_RECORDS.map((rec, index) => {
                const isTamperedNode = tampered && rec.sequence === 2;
                const isDownstreamBroken = tampered && rec.sequence === 3;
                const shownVerdict = isTamperedNode && rec.tamperedVerdict
                  ? rec.tamperedVerdict
                  : rec.intactVerdict;
                const tone =
                  shownVerdict === 'ALLOW'
                    ? 'allow'
                    : shownVerdict === 'WARN'
                      ? 'warn'
                      : 'block';

                return (
                  <Fragment key={rec.sequence}>
                    <article
                      className={cn(
                        styles.record,
                        isTamperedNode && styles.recordTampered,
                        isDownstreamBroken && styles.recordDownstream,
                      )}
                    >
                      <div className={styles.recordHead}>
                        <span className={styles.seq}>seq {rec.sequence}</span>
                        <VerdictBadge label={shownVerdict} tone={tone} />
                      </div>
                      <code className={styles.recordEvent}>{rec.eventLabel}</code>
                      <div className={styles.recordMeta}>
                        <div className={styles.metaLine}>
                          <span className={styles.metaKey}>prev_entry_hash</span>
                          <code
                            className={cn(
                              styles.metaVal,
                              isDownstreamBroken && styles.metaValBroken,
                            )}
                          >
                            {isDownstreamBroken
                              ? 'broken link: expected unmodified seq 2'
                              : rec.prevLinkLabel}
                          </code>
                        </div>
                        <div className={styles.metaLine}>
                          <span className={styles.metaKey}>entry_hash</span>
                          <code
                            className={cn(
                              styles.metaVal,
                              isTamperedNode && styles.metaValBroken,
                            )}
                          >
                            {isTamperedNode
                              ? 'mismatch after verdict change'
                              : rec.entryDigestLabel}
                          </code>
                        </div>
                        <div className={styles.metaLine}>
                          <span className={styles.metaKey}>signature_ref</span>
                          <code className={styles.metaVal}>{rec.signatureLabel}</code>
                        </div>
                      </div>
                    </article>

                    {index < EXAMPLE_CHAIN_RECORDS.length - 1 && (
                      <div
                        className={cn(
                          styles.linkConnector,
                          tampered && index === 1 && styles.linkBroken,
                        )}
                        aria-hidden="true"
                      >
                        {tampered && index === 1 ? (
                          <Unlink2 size={18} strokeWidth={1.5} />
                        ) : (
                          <ArrowRight size={18} strokeWidth={1.5} />
                        )}
                      </div>
                    )}
                  </Fragment>
                );
              })}
            </div>

            <div className={styles.chainFootnote}>
              <span>
                Offline command: <code>watchman evidence verify ./evidence --pub receipt.pub --require-signature --strict-permissions</code>
              </span>
              <a
                href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/evidence-format.md"
                className={styles.docLink}
                target="_blank"
                rel="noopener noreferrer"
              >
                docs/evidence-format.md
              </a>
            </div>
          </div>
        </Reveal>

        <div className={`grid-12 ${styles.splitGrid}`}>
          <div className={styles.statusCol}>
            <h3 className={styles.subHead}>Five verification outcomes</h3>
            <p className={styles.subCopy}>
              Watchman never reduces verification to a boolean. Severity precedence ensures tampering cannot hide behind milder gaps.
            </p>
            <ul className={styles.statusList}>
              {VERIFICATION_STATUSES.map((item) => (
                <li key={item.status} className={styles.statusRow}>
                  <VerdictBadge label={item.status} tone={item.tone} />
                  <p className={styles.statusMeaning}>{item.meaning}</p>
                </li>
              ))}
            </ul>
            <p className={styles.flagNote}>
              <code>ChainIntact</code> and <code>AuthenticityVerified</code> are tracked separately. An unsigned but hash-chained directory reports <code>INCOMPLETE</code>, never <code>VALID</code>.
            </p>
          </div>

          <div className={styles.assuranceCol}>
            <h3 className={styles.subHead}>How much can you verify about evidence sent elsewhere?</h3>
            <p className={styles.subCopy}>
              Sending logs to another server protects against someone rewriting your local machine, but Watchman can only verify levels 1 through 4. Keeping copies safe and locked stays up to the receiver.
            </p>
            <div className={styles.tableWrap}>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th scope="col">Level</th>
                    <th scope="col">Stage</th>
                    <th scope="col">Owner</th>
                    <th scope="col">What it actually proves</th>
                  </tr>
                </thead>
                <tbody>
                  {REMOTE_ASSURANCE_LEVELS.map((row) => (
                    <tr key={row.level}>
                      <td className={styles.levelCell}>{row.level}</td>
                      <td className={styles.nameCell}>{row.name}</td>
                      <td
                        className={
                          row.owner === 'watchman'
                            ? styles.ownerWatchman
                            : styles.ownerReceiver
                        }
                      >
                        {row.owner === 'watchman' ? 'Watchman' : 'Receiver'}
                      </td>
                      <td>{row.proof}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className={styles.assuranceNote}>
              A <code>2xx</code> HTTP response or <code>require_ack</code> echo proves receipt parsing, never durable storage, retention, or WORM object lock. See{' '}
              <a
                href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/remote-evidence.md"
                className={styles.docLink}
                target="_blank"
                rel="noopener noreferrer"
              >
                docs/remote-evidence.md
              </a>
              .
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
