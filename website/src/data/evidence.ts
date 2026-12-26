export interface ExampleChainRecord {
  readonly sequence: number;
  readonly eventLabel: string;
  readonly intactVerdict: 'ALLOW' | 'WARN' | 'BLOCK';
  readonly tamperedVerdict?: 'WARN';
  readonly prevLinkLabel: string;
  readonly entryDigestLabel: string;
  readonly signatureLabel: string;
}

export interface VerificationStatusSpec {
  readonly status: 'VALID' | 'INVALID' | 'INCOMPLETE' | 'UNTRUSTED' | 'UNSUPPORTED';
  readonly tone: 'allow' | 'block' | 'warn' | 'neutral';
  readonly meaning: string;
}

export interface AssuranceLevelSpec {
  readonly level: number;
  readonly name: string;
  readonly owner: 'watchman' | 'receiver';
  readonly proof: string;
}

/**
 * Structural diagram examples only. No real SHA-256 digests or Ed25519 signatures are embedded
 * or presented as genuine cryptographic proof.
 */
export const EXAMPLE_CHAIN_RECORDS: readonly ExampleChainRecord[] = [
  {
    sequence: 1,
    eventLabel: 'tools/call("search")',
    intactVerdict: 'ALLOW',
    prevLinkLabel: 'genesis zero-hash placeholder',
    entryDigestLabel: 'example-entry-digest-01',
    signatureLabel: 'Ed25519 v2 placeholder (receipt-signing)',
  },
  {
    sequence: 2,
    eventLabel: 'tools/call("suspicious_tool")',
    intactVerdict: 'ALLOW',
    tamperedVerdict: 'WARN',
    prevLinkLabel: 'links to example-entry-digest-01',
    entryDigestLabel: 'example-entry-digest-02',
    signatureLabel: 'Ed25519 v2 placeholder (receipt-signing)',
  },
  {
    sequence: 3,
    eventLabel: 'tools/call("dangerous_tool")',
    intactVerdict: 'BLOCK',
    prevLinkLabel: 'links to example-entry-digest-02',
    entryDigestLabel: 'example-entry-digest-03',
    signatureLabel: 'Ed25519 v2 placeholder (receipt-signing)',
  },
];

export const VERIFICATION_STATUSES: readonly VerificationStatusSpec[] = [
  {
    status: 'VALID',
    tone: 'allow',
    meaning:
      'All entries, dual hash chains, and required Ed25519 signatures matched pinned receipt-signing keys.',
  },
  {
    status: 'INVALID',
    tone: 'block',
    meaning:
      'Tampering, digest mismatch, bad signature, sequence gap, truncated line, unsafe symlink, or permissive file mode detected.',
  },
  {
    status: 'INCOMPLETE',
    tone: 'warn',
    meaning:
      'Parsed records are structurally consistent, but completeness or signatures are missing (including unsigned hash chains).',
  },
  {
    status: 'UNTRUSTED',
    tone: 'neutral',
    meaning:
      'Schema and hashes are well-formed, but no pinned trusted public key matches signing_key_fingerprint.',
  },
  {
    status: 'UNSUPPORTED',
    tone: 'neutral',
    meaning: 'Evidence uses an unsupported schema_version or non-Ed25519 signing_alg.',
  },
];

export const REMOTE_ASSURANCE_LEVELS: readonly AssuranceLevelSpec[] = [
  {
    level: 1,
    name: 'Transmitted',
    owner: 'watchman',
    proof: 'The HTTP request left Watchman. Proves send attempt only.',
  },
  {
    level: 2,
    name: 'Accepted',
    owner: 'watchman',
    proof: 'Destination returned a 2xx response status.',
  },
  {
    level: 3,
    name: 'Acknowledged',
    owner: 'watchman',
    proof:
      'With require_ack: true, receiver echoed idempotency key, record digest, and sequence. Proves parsing, not storage.',
  },
  {
    level: 4,
    name: 'Cryptographically verified',
    owner: 'watchman',
    proof: 'watchman evidence verify-remote checks Ed25519 signatures and entry/receipt hashes.',
  },
  {
    level: 5,
    name: 'Independently preserved',
    owner: 'receiver',
    proof:
      'Depends entirely on receiver storage, access control, and retention. Watchman cannot verify this.',
  },
  {
    level: 6,
    name: 'Externally immutable',
    owner: 'receiver',
    proof:
      'Requires WORM, object-lock, or legal-hold controls. Watchman does not configure or verify bucket immutability.',
  },
];
