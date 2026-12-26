import { Fragment, useEffect, useRef, useState } from 'react';
import { ArrowRight, ArrowUpRight, CloudOff, RotateCcw, Unlink2 } from 'lucide-react';
import {
  EXAMPLE_CHAIN_RECORDS,
  REMOTE_ASSURANCE_LEVELS,
  VERIFICATION_STATUSES,
} from '../../data/evidence';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { TextReveal, VerdictBadge } from '../ui';
import styles from './EvidenceSection.module.css';

type ChainMode = 'intact' | 'tampered' | 'remote_fail';

export function EvidenceSection() {
  const [chainMode, setChainMode] = useState<ChainMode>('intact');
  const sectionRef = useRef<HTMLElement>(null);
  const chainGridRef = useRef<HTMLDivElement>(null);
  const lowerGridRef = useRef<HTMLDivElement>(null);
  const scrambleCtxRef = useRef<gsap.Context | null>(null);
  const scrambleRafRef = useRef<number | null>(null);

  const isTampered = chainMode === 'tampered';
  const isRemoteFail = chainMode === 'remote_fail';

  const transitionChainMode = (nextMode: ChainMode) => {
    setChainMode(nextMode);

    if (scrambleRafRef.current !== null) {
      window.cancelAnimationFrame(scrambleRafRef.current);
      scrambleRafRef.current = null;
    }
    scrambleCtxRef.current?.revert();
    scrambleCtxRef.current = null;

    if (prefersReducedMotion()) return;

    scrambleRafRef.current = window.requestAnimationFrame(() => {
      scrambleRafRef.current = null;
      const gridEl = chainGridRef.current;
      if (!gridEl) return;

      scrambleCtxRef.current = gsap.context(() => {
        const digestNodes = gridEl.querySelectorAll<HTMLElement>('[data-digest-scramble]');
        digestNodes.forEach((node, idx) => {
          const targetText = node.textContent ?? '';
          if (!targetText) return;
          gsap.to(node, {
            duration: 0.52,
            scrambleText: {
              text: targetText,
              chars: '0123456789abcdef',
              speed: 0.45,
              revealDelay: idx * 0.035,
            },
            ease: 'none',
          });
        });
      }, gridEl);
    });
  };

  const renderedRecords = isRemoteFail
    ? [
        ...EXAMPLE_CHAIN_RECORDS.slice(0, 2),
        {
          sequence: 3,
          eventLabel: 'correction: remote_delivery_failure',
          intactVerdict: 'BLOCK' as const,
          prevLinkLabel: 'supersedes_receipt_hash -> seq 2',
          entryDigestLabel: 'example-correction-digest-03',
          signatureLabel: 'Ed25519 v2 (evidence_metadata v1)',
        },
      ]
    : EXAMPLE_CHAIN_RECORDS;

  // Scroll-triggered 3D perspective depth elevation for the three chain records
  useEffect(() => {
    const sectionEl = sectionRef.current;
    const gridEl = chainGridRef.current;
    const lowerEl = lowerGridRef.current;
    if (!sectionEl || !gridEl || prefersReducedMotion()) return;

    const ctx = gsap.context(() => {
      const records = gridEl.querySelectorAll<HTMLElement>('[data-chain-record]');
      const connectors = gridEl.querySelectorAll<HTMLElement>('[data-chain-connector]');

      gsap.from(records, {
        y: 30,
        rotateX: 6,
        opacity: 0,
        transformOrigin: '50% 0%',
        duration: 0.78,
        stagger: 0.1,
        ease: 'power3.out',
        clearProps: 'transform,opacity',
        scrollTrigger: {
          trigger: gridEl,
          start: 'top 84%',
          once: true,
        },
      });

      if (connectors.length > 0) {
        gsap.from(connectors, {
          opacity: 0,
          x: -6,
          duration: 0.45,
          stagger: 0.12,
          delay: 0.22,
          ease: 'power2.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: gridEl,
            start: 'top 84%',
            once: true,
          },
        });
      }

      if (lowerEl) {
        const cols = lowerEl.querySelectorAll<HTMLElement>('[data-evidence-col]');
        gsap.from(cols, {
          y: 22,
          opacity: 0,
          duration: 0.7,
          stagger: 0.1,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: lowerEl,
            start: 'top 85%',
            once: true,
          },
        });
      }
    }, sectionEl);

    return () => ctx.revert();
  }, []);

  // Clean up any active ScrambleText context or pending frame on unmount
  useEffect(() => {
    return () => {
      if (scrambleRafRef.current !== null) {
        window.cancelAnimationFrame(scrambleRafRef.current);
      }
      scrambleCtxRef.current?.revert();
    };
  }, []);

  return (
    <section
      ref={sectionRef}
      id="evidence"
      data-surface="archival"
      aria-labelledby="evidence-heading"
      className={styles.section}
    >
      <div className="container">
        <div className={styles.header}>
          <div className={styles.eyebrowRow}>
            <span className={styles.seam} aria-hidden="true" />
            <span className={styles.eyebrowText}>Evidence</span>
          </div>
          <TextReveal
            as="h2"
            id="evidence-heading"
            text="Records you can check"
            mutedSuffix="offline."
          />
          <p className={styles.lead}>
            Every decision appends a redacted receipt (schema v2; legacy v1 remains verifiable) to a lifetime-locked hash-chained log. Optional Ed25519 signatures and superseding correction receipts keep the final outcome honest.
          </p>
        </div>

        <div className={styles.chainBand}>
          <div className={styles.chainToolbar}>
            <div className={styles.exampleLabelWrap}>
              <span className={styles.exampleTitle}>
                Flight-recorder chain structure (schema v2 · illustrative)
              </span>
              <span className={styles.exampleDisclaimer}>
                Placeholder labels only. Not real SHA-256 hashes, Ed25519 signatures, or live verification output.
              </span>
            </div>

            <fieldset className={styles.chainActions}>
              <legend className="sr-only">Chain simulations</legend>
              <button
                type="button"
                className={cn(styles.simBtn, isTampered && styles.simBtnDanger)}
                aria-pressed={isTampered}
                onClick={() => transitionChainMode(isTampered ? 'intact' : 'tampered')}
              >
                <Unlink2 size={14} strokeWidth={1.6} aria-hidden="true" />
                <span>Simulate edit on seq 2</span>
              </button>
              <button
                type="button"
                className={cn(styles.simBtn, isRemoteFail && styles.simBtnAccent)}
                aria-pressed={isRemoteFail}
                onClick={() => transitionChainMode(isRemoteFail ? 'intact' : 'remote_fail')}
              >
                <CloudOff size={14} strokeWidth={1.6} aria-hidden="true" />
                <span>Simulate remote fail</span>
              </button>
              {chainMode !== 'intact' && (
                <button
                  type="button"
                  className={cn(styles.simBtn, styles.simBtnQuiet)}
                  onClick={() => transitionChainMode('intact')}
                >
                  <RotateCcw size={14} strokeWidth={1.6} aria-hidden="true" />
                  <span>Restore</span>
                </button>
              )}
            </fieldset>
          </div>

          <div
            className={cn(
              styles.stateBanner,
              isTampered && styles.stateBannerDanger,
              isRemoteFail && styles.stateBannerAccent,
            )}
            aria-live="polite"
          >
            {chainMode === 'intact' &&
              'State: links intact · exclusive OS writer lock (flock / LockFileEx) active · diagnostic recorder.lease only.'}
            {chainMode === 'tampered' &&
              'Tamper detected: seq 2 digest changed and seq 3 prev_entry_hash link broke — offline verifier returns INVALID.'}
            {chainMode === 'remote_fail' &&
              'Fail-closed remote delivery failure (F22-06): seq 3 appends a signed BLOCK correction receipt superseding seq 2 while preserving audit history.'}
          </div>

          <div ref={chainGridRef} className={styles.chainGrid}>
            {renderedRecords.map((rec, index) => {
              const isTamperedNode = isTampered && rec.sequence === 2;
              const isDownstreamBroken = isTampered && rec.sequence === 3;
              const isCorrectionNode = isRemoteFail && rec.sequence === 3;
              const shownVerdict =
                isTamperedNode && 'tamperedVerdict' in rec && rec.tamperedVerdict
                  ? rec.tamperedVerdict
                  : rec.intactVerdict;
              const tone =
                shownVerdict === 'ALLOW'
                  ? 'allow'
                  : shownVerdict === 'WARN'
                    ? 'warn'
                    : 'block';

              const prevLinkText = isDownstreamBroken
                ? 'broken link: expected unmodified seq 2'
                : rec.prevLinkLabel;
              const entryDigestText = isTamperedNode
                ? 'mismatch after verdict change'
                : rec.entryDigestLabel;

              return (
                <Fragment key={rec.sequence}>
                  <article
                    data-chain-record=""
                    className={cn(
                      styles.record,
                      (isTamperedNode || isDownstreamBroken) && styles.recordTampered,
                      isCorrectionNode && styles.recordCorrection,
                    )}
                  >
                    <div className={styles.recordHead}>
                      <span className={styles.seq}>
                        seq 0{rec.sequence}
                        {isCorrectionNode ? ' · correction' : ''}
                      </span>
                      <VerdictBadge label={shownVerdict} tone={tone} />
                    </div>
                    <code className={styles.recordEvent}>{rec.eventLabel}</code>
                    <div className={styles.recordMeta}>
                      <div className={styles.metaLine}>
                        <span className={styles.metaKey}>
                          {isCorrectionNode ? 'evidence_metadata' : 'prev_entry_hash'}
                        </span>
                        <code
                          data-digest-scramble=""
                          className={cn(
                            styles.metaVal,
                            isDownstreamBroken && styles.metaValBroken,
                          )}
                        >
                          {prevLinkText}
                        </code>
                      </div>
                      <div className={styles.metaLine}>
                        <span className={styles.metaKey}>entry_hash</span>
                        <code
                          data-digest-scramble=""
                          className={cn(
                            styles.metaVal,
                            isTamperedNode && styles.metaValBroken,
                          )}
                        >
                          {entryDigestText}
                        </code>
                      </div>
                      <div className={styles.metaLine}>
                        <span className={styles.metaKey}>signature_ref</span>
                        <code className={styles.metaVal}>{rec.signatureLabel}</code>
                      </div>
                    </div>
                  </article>

                  {index < renderedRecords.length - 1 && (
                    <div
                      data-chain-connector=""
                      className={cn(
                        styles.linkConnector,
                        isTampered && index === 1 && styles.linkBroken,
                      )}
                      aria-hidden="true"
                    >
                      {isTampered && index === 1 ? (
                        <Unlink2 size={18} strokeWidth={1.6} />
                      ) : (
                        <ArrowRight size={18} strokeWidth={1.6} />
                      )}
                    </div>
                  )}
                </Fragment>
              );
            })}
          </div>

          <div className={styles.chainFootnote}>
            <code className={styles.cliLine}>
              watchman evidence verify ./evidence --pub receipt.pub --require-signature --strict-permissions
            </code>
            <a
              href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/evidence-format.md"
              className={styles.docLink}
              target="_blank"
              rel="noopener noreferrer"
            >
              <span>docs/evidence-format.md</span>
              <ArrowUpRight size={12} strokeWidth={1.5} aria-hidden="true" />
            </a>
          </div>
        </div>

        <div ref={lowerGridRef} className={`grid-12 ${styles.splitGrid}`}>
          <div data-evidence-col="" className={styles.statusCol}>
            <h3 className={styles.subHead}>Five verification outcomes</h3>
            <p className={styles.subCopy}>
              Watchman never collapses verification to a boolean. Severity precedence prevents tampering from hiding behind milder gaps.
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

          <div data-evidence-col="" className={styles.assuranceCol}>
            <h3 className={styles.subHead}>Remote evidence assurance boundary</h3>
            <p className={styles.subCopy}>
              Remote shipping protects against local disk rewriting, but Watchman can only verify levels 1–4. Durable retention and immutability belong strictly to the receiver.
            </p>
            <div className={styles.tableWrap} data-lenis-prevent>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th scope="col">Lvl</th>
                    <th scope="col">Stage</th>
                    <th scope="col">Owner</th>
                    <th scope="col">What it actually proves</th>
                  </tr>
                </thead>
                <tbody>
                  {REMOTE_ASSURANCE_LEVELS.map((row) => (
                    <tr
                      key={row.level}
                      className={cn(row.level === 5 && styles.trustDividerRow)}
                    >
                      <td className={styles.levelCell}>{row.level}</td>
                      <td className={styles.nameCell}>{row.name}</td>
                      <td>
                        <span
                          className={
                            row.owner === 'watchman'
                              ? styles.ownerWatchman
                              : styles.ownerReceiver
                          }
                        >
                          {row.owner === 'watchman' ? 'Watchman' : 'Receiver'}
                        </span>
                      </td>
                      <td>{row.proof}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className={styles.assuranceNote}>
              A <code>2xx</code> response or <code>require_ack</code> echo proves receipt parsing, never durable storage or WORM object lock. See{' '}
              <a
                href="https://github.com/Sourojitbanerjee/WatchmanAI/blob/main/docs/remote-evidence.md"
                className={styles.docLinkInline}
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
