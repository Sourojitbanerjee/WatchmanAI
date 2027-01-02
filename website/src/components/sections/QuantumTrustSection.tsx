import { useState } from 'react';
import {
  Archive,
  Check,
  Copy,
  FileCode2,
  Gauge,
  KeyRound,
  Lock,
  Radio,
  ShieldCheck,
} from 'lucide-react';
import { cn } from '../../lib/cn';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';
import { SectionShell } from '../ui';
import { HeroBoundaryPreview } from './HeroBoundaryPreview';
import styles from './QuantumTrustSection.module.css';

const CRYPTO_TABS = [
  {
    id: 'hpke',
    label: 'Hybrid KEM Seal',
    command: 'watchman pq keygen-kem --profile mlkem1024-p384-hkdfsha384-aes256gcm --priv-out k.priv --pub-out k.pub\nwatchman pq seal evidence.tar --pub k.pub --context audit-2027 -o evidence.sealed.json',
    output: `{
  "schema": "watchman.pq-sealed/v1",
  "profile": "mlkem1024-p384-hkdfsha384-aes256gcm",
  "key_id": "sha3-256:9f4a21c8b07e...",
  "context": "audit-2027"
}`,
    note: 'Built directly on Go 1.26 stdlib crypto/hpke (RFC 9180) and crypto/mlkem (FIPS 203).',
  },
  {
    id: 'sig',
    label: 'Ed25519 + SLH-DSA',
    command: 'watchman pq keygen-sig --priv-out pq.priv --pub-out pq.pub\nwatchman pq sign watchman_0.2.0_checksums.txt --key pq.priv --context release -o checksums.pq.sig.json',
    output: `VALID hybrid PQ signature:
  key_id=sha3-256:3c81e4...
  ed25519=OK
  slhdsa_shake128f=OK
  dual_digest=SHA-256||SHA3-256 OK`,
    note: 'Strict AND composition: tampering with either Ed25519 or SLH-DSA rejects verification immediately.',
  },
  {
    id: 'merkle',
    label: 'Merkle Proofs',
    command: 'watchman evidence merkle build ./evidence --pq-key pq.priv -o sth.json\nwatchman evidence merkle verify-consistency cp.json --old-sth old.sth.json --new-sth sth.json',
    output: `VALID append-only consistency proof:
  schema=watchman.merkle-transparency/v1
  old_size=128 new_size=512
  roots=SHA-256+SHA3-256 domain=0x00/0x01`,
    note: 'RFC 9162 domain-separated trees prevent split-view history rewrites and leaf/node confusion.',
  },
  {
    id: 'wasm',
    label: 'WASM Verifier',
    command: 'GOOS=js GOARCH=wasm go build -o watchman-verifier.wasm ./cmd/watchman-verifier-wasm',
    output: `window.WatchmanVerifier.verifyHybridPQ(pubJSON, sigJSON, payload)
window.WatchmanVerifier.verifyMerkleInclusion(leaf, proofJSON, sthJSON)
window.WatchmanVerifier.verifyDSSE(envelopeJSON, ed25519Pub)`,
    note: 'Verify DSSE v1, hybrid PQ signatures, and Merkle inclusion locally in the browser with zero server calls.',
  },
] as const;

export function QuantumTrustSection() {
  const [tabId, setTabId] = useState<(typeof CRYPTO_TABS)[number]['id']>('sig');
  const { status, copy } = useCopyToClipboard();
  const copied = status === 'copied';
  const active = CRYPTO_TABS.find((t) => t.id === tabId) ?? CRYPTO_TABS[1];

  return (
    <SectionShell
      id="v02"
      headingId="v02-heading"
      eyebrow="Built for serious security"
      title="Tamper-proof audit logs"
      mutedTitle="built to last decades."
      lead="Every security rule runs free under Apache-2.0 in a single fast Go binary—giving you OS-level sandboxing, archive inspection, and quantum-resistant signed receipts without a paid tier."
      surface="paper"
      ruleTop
      showSeam
    >
      <div className={styles.bentoGrid}>
        {/* Featured Card: Hybrid Post-Quantum & Merkle Verification Workbench */}
        <article className={cn(styles.card, styles.cardWide)}>
          <div className={styles.cardTop}>
            <div className={styles.cardIcon}>
              <KeyRound size={16} strokeWidth={1.6} aria-hidden="true" />
            </div>
            <span className={styles.cardMeta}>internal/pqcrypto · internal/transparency</span>
          </div>

          <h3 className={styles.cardTitle}>Future-proof signed logs & receipts</h3>
          <p className={styles.cardDesc}>
            Locks audit records against tampering and future quantum computers using hybrid ML-KEM + ECDH encryption, dual Ed25519 + SLH-DSA-SHAKE-128f signatures, and append-only RFC 9162 Merkle proofs.
          </p>

          <div className={styles.workbench}>
            <div className={styles.workbenchTabs} role="tablist" aria-label="Cryptographic verification workflows">
              {CRYPTO_TABS.map((tab) => {
                const isActive = tab.id === active.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    className={cn(styles.wbTab, isActive && styles.wbTabActive)}
                    onClick={() => setTabId(tab.id)}
                  >
                    {tab.label}
                  </button>
                );
              })}
              <button
                type="button"
                className={styles.wbCopy}
                onClick={() => copy(active.command)}
                aria-label={copied ? 'Copied command' : 'Copy command'}
              >
                {copied ? <Check size={13} strokeWidth={1.8} /> : <Copy size={13} strokeWidth={1.6} />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <pre className={styles.wbCmd}>
              <code>{active.command}</code>
            </pre>
            <pre className={styles.wbOut}>
              <code>{active.output}</code>
            </pre>
            <p className={styles.wbNote}>{active.note}</p>
          </div>
        </article>

        {/* Right Card: Kernel Confinement */}
        <article className={cn(styles.card, styles.cardSide)}>
          <div className={styles.cardTop}>
            <div className={styles.cardIcon}>
              <Lock size={16} strokeWidth={1.6} aria-hidden="true" />
            </div>
            <span className={styles.cardMeta}>internal/process</span>
          </div>
          <h3 className={styles.cardTitle}>OS-level sandboxing</h3>
          <p className={styles.cardDesc}>
            Restricts what files and network ports your AI agent subprocess can touch before it even starts—using Linux Landlock and seccomp-BPF, macOS Seatbelt, or Windows Job Objects.
          </p>
          <dl className={styles.kvList}>
            <div className={styles.kvRow}>
              <dt>Linux</dt>
              <dd>Landlock · seccomp-BPF · CLONE_NEWNET</dd>
            </div>
            <div className={styles.kvRow}>
              <dt>macOS</dt>
              <dd>Seatbelt (deny network*) · pgroup kill</dd>
            </div>
            <div className={styles.kvRow}>
              <dt>Windows</dt>
              <dd>Suspended JobObject · CTRL_BREAK</dd>
            </div>
            <div className={styles.kvRow}>
              <dt>Chaining</dt>
              <dd>Strict egress_proxy · 0 direct fallback</dd>
            </div>
          </dl>
        </article>

        {/* Bottom 3 Pillars */}
        <article className={cn(styles.card, styles.cardThird)}>
          <div className={styles.cardTop}>
            <div className={styles.cardIcon}>
              <Archive size={16} strokeWidth={1.6} aria-hidden="true" />
            </div>
            <span className={styles.cardMeta}>internal/scanner</span>
          </div>
          <h3 className={styles.cardTitle}>Catches secrets hidden in archives</h3>
          <p className={styles.cardDesc}>
            Unpacks gzip, zlib, bzip2, zip, and tar layers hidden inside base64, hex, or base32 before scanning. Automatically blocks unreadable formats like encrypted ZIPs, 7z, and rar.
          </p>
        </article>

        <article className={cn(styles.card, styles.cardThird)}>
          <div className={styles.cardTop}>
            <div className={styles.cardIcon}>
              <Radio size={16} strokeWidth={1.6} aria-hidden="true" />
            </div>
            <span className={styles.cardMeta}>mediation · scan-api</span>
          </div>
          <h3 className={styles.cardTitle}>Verified headers & Scan API</h3>
          <p className={styles.cardDesc}>
            Stamps downstream services with signed Watchman-Mediation headers and MCP _meta tags, plus a built-in POST /api/v1/scan HTTP endpoint to test prompts and payloads.
          </p>
        </article>

        <article className={cn(styles.card, styles.cardThird)}>
          <div className={styles.cardTop}>
            <div className={styles.cardIcon}>
              <Gauge size={16} strokeWidth={1.6} aria-hidden="true" />
            </div>
            <span className={styles.cardMeta}>budget · contract · otlp</span>
          </div>
          <h3 className={styles.cardTitle}>Spending caps & live alerts</h3>
          <p className={styles.cardDesc}>
            Stops runaway agent loops from draining API credits, locks approved tool behavior, streams alerts to OpenTelemetry (OTLP), and serves a read-only local evidence viewer.
          </p>
        </article>
      </div>

      {/* Interactive 3D Optical Boundary Stage cleanly showcased below the hero */}
      <div className={styles.liveGateBand}>
        <div className={styles.liveGateCopy}>
          <div className={styles.liveGateKicker}>
            <ShieldCheck size={15} strokeWidth={1.6} aria-hidden="true" />
            <span>Interactive policy gate</span>
          </div>
          <h3 className={styles.liveGateTitle}>Inspect how Watchman rules decide before dispatch</h3>
          <p className={styles.liveGateDesc}>
            Switch between Allow, Block, and Approval to inspect the exact stages Watchman executes—framing checks, scanner hits, precedence ordering, and signed receipt output.
          </p>
          <div className={styles.liveGateLinks}>
            <a href="/.well-known/product-facts.json" className={styles.trustChip}>
              <FileCode2 size={13} strokeWidth={1.6} aria-hidden="true" />
              <span>product-facts.json</span>
            </a>
            <a href="/llms.txt" className={styles.trustChip}>
              <FileCode2 size={13} strokeWidth={1.6} aria-hidden="true" />
              <span>llms.txt</span>
            </a>
            <a href="/schemas/action-receipt-v2.schema.json" className={styles.trustChip}>
              <FileCode2 size={13} strokeWidth={1.6} aria-hidden="true" />
              <span>receipt-v2.schema.json</span>
            </a>
          </div>
        </div>
        <div className={styles.liveGateVisual}>
          <HeroBoundaryPreview />
        </div>
      </div>
    </SectionShell>
  );
}
