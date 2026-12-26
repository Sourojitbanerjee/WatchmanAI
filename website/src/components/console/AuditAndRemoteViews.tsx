import { useState } from 'react';
import {
  EXAMPLE_CHAIN_RECORDS,
  REMOTE_ASSURANCE_LEVELS,
  VERIFICATION_STATUSES,
} from '../../data/evidence';
import { cn } from '../../lib/cn';
import { CodeBlock, VerdictBadge } from '../ui';
import styles from './ConsoleViews.module.css';

export function AuditEvidenceView() {
  const [mode, setMode] = useState<'intact' | 'tampered' | 'remote_fail'>('intact');

  const records =
    mode === 'remote_fail'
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

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Audit evidence & flight recorder</h1>
          <p className={styles.viewSub}>
            Schema v2 receipts, lifetime-exclusive writer lock (<code>flock</code> / <code>LockFileEx</code>), and offline verification states.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-xs)', flexWrap: 'wrap' }}>
          <button
            type="button"
            className={cn(styles.ctrlBtn, mode === 'intact' && styles.ctrlBtnActive)}
            onClick={() => setMode('intact')}
          >
            Intact
          </button>
          <button
            type="button"
            className={cn(styles.ctrlBtn, mode === 'tampered' && styles.ctrlBtnDanger)}
            onClick={() => setMode('tampered')}
          >
            Tamper seq 2
          </button>
          <button
            type="button"
            className={cn(styles.ctrlBtn, mode === 'remote_fail' && styles.ctrlBtnActive)}
            onClick={() => setMode('remote_fail')}
          >
            Remote fail correction
          </button>
        </div>
      </div>

      <div className={styles.gridAsym}>
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Illustrative hash-chained segment</span>
            <span className={styles.panelMeta}>
              {mode === 'intact' ? 'VALID (example)' : mode === 'tampered' ? 'INVALID (break)' : 'F22-06 correction'}
            </span>
          </div>
          <div className={styles.tableWrap}>
            <table className={styles.dataTable}>
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">Operation</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Link / metadata</th>
                </tr>
              </thead>
              <tbody>
                {records.map((rec) => {
                  const isTamper = mode === 'tampered' && rec.sequence >= 2;
                  const shownVerdict =
                    mode === 'tampered' && rec.sequence === 2 ? 'WARN' : rec.intactVerdict;
                  return (
                    <tr
                      key={rec.sequence}
                      className={isTamper ? styles.rowSelected : undefined}
                    >
                      <td className={styles.monoCell}>seq {rec.sequence}</td>
                      <td className={styles.monoCell}>{rec.eventLabel}</td>
                      <td>
                        <VerdictBadge
                          label={shownVerdict}
                          tone={shownVerdict === 'ALLOW' ? 'allow' : shownVerdict === 'WARN' ? 'warn' : 'block'}
                        />
                      </td>
                      <td className={styles.monoCell}>
                        {mode === 'tampered' && rec.sequence === 3
                          ? 'BROKEN: expected unmodified seq 2'
                          : rec.prevLinkLabel}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Diagnostic writer lease</span>
            <span className={styles.panelMeta}>recorder.lease</span>
          </div>
          <div className={styles.panelBody}>
            <CodeBlock
              language="json"
              title="recorder.lease (diagnostic_only)"
              code={`{
  "schema_version": 1,
  "lock_authority": "os_file_lock",
  "lease_authority": "diagnostic_only",
  "second_writer_error": "ErrWriterActive"
}`}
              note="Timestamps and lease contents are never used for ownership; OS flock / LockFileEx enforces single-writer exclusivity."
            />
          </div>
        </div>
      </div>

      <div className={styles.grid2}>
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Five verification outcomes</span>
          </div>
          <div className={styles.tableWrap}>
            <table className={styles.dataTable}>
              <tbody>
                {VERIFICATION_STATUSES.map((s) => (
                  <tr key={s.status}>
                    <td style={{ width: '9rem' }}>
                      <VerdictBadge label={s.status} tone={s.tone} />
                    </td>
                    <td>{s.meaning}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Offline verification CLI</span>
          </div>
          <div className={styles.panelBody}>
            <CodeBlock
              language="shell"
              title="Verify & export evidence"
              code={`watchman evidence verify ./evidence \\
  --pub receipt.pub \\
  --require-signature \\
  --strict-permissions

watchman evidence export ./evidence \\
  --pub receipt.pub \\
  --output ./evidence-export.json`}
            />
          </div>
        </div>
      </div>
    </>
  );
}

const REMOTE_SINKS = [
  { name: 'HTTPS evidence sink', detail: 'Canonical envelope forwarding with optional require_ack echo check.' },
  { name: 'S3-compatible PUT store', detail: 'Authenticated PUT only; bucket WORM/immutability not configured or verified.' },
  { name: 'Webhook (JSON POST)', detail: 'Bearer token file, verified TLS, same-origin redirects.' },
  { name: 'Syslog (RFC 5424)', detail: 'UDP, TCP, or verified TLS with sanitized JSON MSG.' },
  { name: 'Splunk HEC', detail: 'Standard event envelope with Authorization: Splunk token.' },
  { name: 'Elastic bulk API', detail: 'NDJSON create actions; bulk errors flagged as failures.' },
] as const;

export function RemoteVerificationView() {
  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Remote evidence verification</h1>
          <p className={styles.viewSub}>
            Honest six-level assurance model separating what Watchman verifies (1–4) from receiver-side retention (5–6).
          </p>
        </div>
      </div>

      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <span className={styles.panelTitle}>Remote assurance levels (1–6)</span>
          <span className={styles.panelMeta}>docs/remote-evidence.md</span>
        </div>
          <div className={styles.tableWrap} data-lenis-prevent>
            <table className={styles.dataTable}>
            <thead>
              <tr>
                <th scope="col">Level</th>
                <th scope="col">Stage</th>
                <th scope="col">Owner</th>
                <th scope="col">What it proves</th>
              </tr>
            </thead>
            <tbody>
              {REMOTE_ASSURANCE_LEVELS.map((row) => (
                <tr key={row.level}>
                  <td className={styles.monoCell}>{row.level}</td>
                  <td className={styles.monoCell}>{row.name}</td>
                  <td>
                    <span
                      className={cn(
                        styles.badgeText,
                        row.owner === 'watchman' ? styles.badgeAllow : styles.badgeWarn,
                      )}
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
      </div>

      <div className={styles.grid2}>
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Supported sinks & exporters</span>
            <span className={styles.panelMeta}>Local test servers only</span>
          </div>
          <div className={styles.tableWrap}>
            <table className={styles.dataTable}>
              <tbody>
                {REMOTE_SINKS.map((sink) => (
                  <tr key={sink.name}>
                    <td className={styles.monoCell}>{sink.name}</td>
                    <td>{sink.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>Schema v2 correction metadata (F22-06)</span>
          </div>
          <div className={styles.panelBody}>
            <CodeBlock
              language="json"
              title="evidence_metadata (version: 1)"
              code={`{
  "schema_version": 2,
  "verdict": "BLOCK",
  "outcome": "blocked",
  "reason_code": "evidence_failure",
  "evidence_metadata": {
    "version": 1,
    "finalization": "remote_delivery_failure",
    "supersedes_receipt_id": "<allowed-receipt-id>",
    "supersedes_receipt_hash": "<allowed-receipt-hash>",
    "delivery_policy": "fail_closed"
  }
}`}
              note="Appended locally when remote delivery fails under fail_closed for an initially allowed call."
            />
          </div>
        </div>
      </div>
    </>
  );
}
