# WatchmanAI Cryptographic Architecture

WatchmanAI uses **standards-based classical and hybrid post-quantum cryptography** built strictly on **Go 1.26's standard library** (zero external cryptography dependencies). No algorithm is described as "unbreakable" without qualification; security rests on standard mathematical hardness assumptions and strict defense-in-depth **AND** composition.

## 1. Hybrid Post-Quantum Key Encapsulation (`internal/pqcrypto`)
Built directly on Go 1.26 stdlib `crypto/hpke` (RFC 9180) and `crypto/mlkem` (NIST FIPS 203):

| Profile | Post-Quantum KEM | Classical ECDH | KDF | AEAD |
|---|---|---|---|---|
| `mlkem768-x25519-shake256-aes256gcm` (default) | ML-KEM-768 | X25519 | SHAKE256 | AES-256-GCM |
| `mlkem1024-p384-hkdfsha384-aes256gcm` | ML-KEM-1024 | NIST P-384 | HKDF-SHA384 | AES-256-GCM |

Confidentiality holds if **either** the lattice KEM (ML-KEM) **or** the classical curve (X25519 / P-384) remains secure, mitigating "harvest now, decrypt later" attacks on exported evidence bundles and backups. Context strings are bound into the HPKE `info` field; private key buffers are zeroized after use.

CLI: `watchman pq keygen-kem`, `watchman pq seal`, `watchman pq open`.

## 2. Hybrid Post-Quantum Dual Signatures (`internal/pqcrypto`)
Format: `watchman.hybrid-sig/v1`. Every signature covers a **domain-separated dual digest** (`SHA-256 || SHA3-256`) with **strict AND verification**:
- **Classical:** Ed25519 (`crypto/ed25519`)
- **Post-Quantum:** Pure-Go **FIPS 205 `SLH-DSA-SHAKE-128f`** stateless hash-based signature scheme (`crypto/sha3.NewSHAKE256()`). Zero lattice arithmetic, zero floating point, zero rejection-sampling timing loops. Security reduces solely to SHAKE256 preimage/second-preimage resistance.

> **Honest certification note:** SLH-DSA-SHAKE-128f is verified by automated round-trip, determinism, context-binding, and bit-flip tamper tests in `internal/pqcrypto`. Run external NIST ACVP Known Answer Test vectors before claiming formal FIPS 205 module validation or third-party certification.

CLI: `watchman pq keygen-sig`, `watchman pq sign`, `watchman pq verify`.

## 3. RFC 9162 Dual-Hash Merkle Transparency Log (`internal/transparency`)
- Domain-separated leaves (`0x00 || payload`) and interior nodes (`0x01 || left || right`) eliminate leaf-vs-node confusion attacks.
- Every node and root stores **both** `SHA-256` and `SHA3-256` digests.
- Supports Signed Tree Heads (Ed25519 and/or Hybrid Ed25519 + SLH-DSA-SHAKE-128f), `InclusionProof` (§2.1.3), and append-only `ConsistencyProof` (§2.1.4) to detect rewritten or split-view evidence logs.

CLI: `watchman evidence merkle build`, `prove`, `verify`, `verify-consistency`.

## 4. Receipts, DSSE / in-toto, Mediation Envelopes & WASM Verifier
- **Receipts v1/v2:** Ed25519-signed hash-chained flight recorder (`internal/flightrecorder`, `internal/receipt`).
- **DSSE v1 / in-toto Statement v1:** RFC 8785 JCS canonicalization (`internal/evidence/jcs.go`, `dsse.go`).
- **Mediation Envelopes:** RFC 8941 Structured-Fields Dictionary carried on `Watchman-Mediation` HTTP headers (with redirect `hop` counter) and MCP `_meta["ai.watchman/mediation"]`.
- **Offline Verifiers:** `cmd/watchman-verifier` (CLI) and `cmd/watchman-verifier-wasm` (`GOOS=js GOARCH=wasm`, sharing `internal/verifiercore`).
