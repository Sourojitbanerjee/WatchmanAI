// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package receipt implements Watchman's versioned, canonical, secret-safe,
// Ed25519-signed security action receipts for verifiable agent evidence.
package receipt

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// CurrentSchemaVersion identifies the current receipt JSON schema version.
	CurrentSchemaVersion = 2
	// LegacySchemaVersion identifies the original v1 receipt schema. Receipts
	// with this version remain strictly decodable and verifiable with the v1
	// domain-separated hash and signature preimages.
	LegacySchemaVersion = 1

	// EvidenceMetadataVersion is the version of the structured evidence metadata
	// attached to schema v2 receipts.
	EvidenceMetadataVersion = 1
	// FinalizationRemoteDeliveryFailure marks a receipt that supersedes an
	// initially allowed record because fail_closed remote delivery failed and
	// the protected operation was blocked.
	FinalizationRemoteDeliveryFailure = "remote_delivery_failure"

	// SigningAlgEd25519 identifies Watchman's Ed25519 receipt signature scheme.
	SigningAlgEd25519 = "Ed25519"

	// GenesisReceiptHash is the zero-hash predecessor bound to the first receipt in a sequence.
	GenesisReceiptHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

	coreDomainPrefixV1 = "watchman-receipt-core-v1\x00"
	sigDomainPrefixV1  = "watchman-receipt-sig-v1\x00"
	coreDomainPrefixV2 = "watchman-receipt-core-v2\x00"
	sigDomainPrefixV2  = "watchman-receipt-sig-v2\x00"
	maxReceiptBytes    = 512 * 1024
)

var (
	// ErrUnsupportedSchema reports an unrecognized receipt schema_version.
	ErrUnsupportedSchema = errors.New("receipt: unsupported schema_version")
	// ErrUnsupportedAlgorithm reports an unsupported signing_alg.
	ErrUnsupportedAlgorithm = errors.New("receipt: unsupported signing_alg")
	// ErrMalformedReceipt reports structural, field, timestamp, or encoding corruption.
	ErrMalformedReceipt = errors.New("receipt: malformed or ambiguous receipt")
	// ErrDigestMismatch reports a computed receipt_hash mismatch against canonical bytes.
	ErrDigestMismatch = errors.New("receipt: receipt_hash mismatch")
	// ErrSecretLeak reports raw secret or private key material inside a receipt field.
	ErrSecretLeak = errors.New("receipt: unredacted secret or private key detected")
	// ErrWrongKeyPurpose reports a key whose purpose does not match receipt-signing.
	ErrWrongKeyPurpose = errors.New("receipt: signing key purpose mismatch")
	// ErrSignatureInvalid reports missing, malformed, or cryptographically invalid signatures.
	ErrSignatureInvalid = errors.New("receipt: signature verification failed")
)

// Outcome distinguishes intended actions, enforcement decisions, and observed outcomes.
type Outcome string

const (
	OutcomeIntended         Outcome = "intended"
	OutcomeAllowed          Outcome = "allowed"
	OutcomeBlocked          Outcome = "blocked"
	OutcomeApprovalRequired Outcome = "approval_required"
	OutcomeContained        Outcome = "contained"
	OutcomeKillSwitched     Outcome = "kill_switched"
	OutcomeExecuted         Outcome = "executed"
	OutcomeExecutionFailed  Outcome = "execution_failed"
)

// ActionCategory classifies the security boundary producing a receipt.
type ActionCategory string

const (
	CategoryNetworkEgress   ActionCategory = "network_egress"
	CategoryMCPMediation    ActionCategory = "mcp_mediation"
	CategoryA2AMediation    ActionCategory = "a2a_mediation"
	CategoryToolInvocation  ActionCategory = "tool_invocation"
	CategoryWebSocketFrame  ActionCategory = "websocket_frame"
	CategoryProcessExec     ActionCategory = "process_execution"
	CategoryApprovalLife    ActionCategory = "approval_lifecycle"
	CategoryContainmentLife ActionCategory = "containment_lifecycle"
	CategoryKillSwitchLife  ActionCategory = "killswitch_lifecycle"
	CategoryPolicyEnforce   ActionCategory = "policy_enforcement"
	CategoryOperatorRecord  ActionCategory = "operator_recorded"
)

// EvidenceMetadata is versioned, structured evidence finalization metadata.
// It is signed and hashed as part of a schema v2 receipt canonical core.
type EvidenceMetadata struct {
	Version               int    `json:"version"`
	Finalization          string `json:"finalization,omitempty"`
	SupersedesReceiptID   string `json:"supersedes_receipt_id,omitempty"`
	SupersedesReceiptHash string `json:"supersedes_receipt_hash,omitempty"`
	DeliveryPolicy        string `json:"delivery_policy,omitempty"`
}

// RedactedFinding holds a single sanitized detection item safe for durable receipts.
type RedactedFinding struct {
	ID               string `json:"id"`
	Scanner          string `json:"scanner"`
	RuleID           string `json:"rule_id"`
	Category         string `json:"category"`
	Severity         string `json:"severity"`
	Action           string `json:"action"`
	Location         string `json:"location,omitempty"`
	Reason           string `json:"reason"`
	RedactedEvidence string `json:"redacted_evidence,omitempty"`
	Immutable        bool   `json:"immutable,omitempty"`
}

// Receipt is Watchman's versioned, canonical, tamper-evident security action receipt.
type Receipt struct {
	SchemaVersion         int                `json:"schema_version"`
	ReceiptID             string             `json:"receipt_id"`
	EventID               string             `json:"event_id"`
	Timestamp             string             `json:"timestamp"`
	AgentID               string             `json:"agent_id,omitempty"`
	SessionID             string             `json:"session_id,omitempty"`
	Transport             string             `json:"transport"`
	ActionCategory        ActionCategory     `json:"action_category"`
	RequestedOperation    string             `json:"requested_operation"`
	Target                string             `json:"target,omitempty"`
	ArgsDigest            string             `json:"args_digest,omitempty"`
	Verdict               decision.Verdict   `json:"verdict"`
	Outcome               Outcome            `json:"outcome"`
	PolicyID              string             `json:"policy_id,omitempty"`
	RuleID                string             `json:"rule_id,omitempty"`
	ReasonCode            blockreason.Reason `json:"reason_code,omitempty"`
	Reason                string             `json:"reason,omitempty"`
	RedactedFindings      []RedactedFinding  `json:"redacted_findings,omitempty"`
	EvidenceMetadata      *EvidenceMetadata  `json:"evidence_metadata,omitempty"`
	PrevReceiptHash       string             `json:"prev_receipt_hash"`
	ReceiptHash           string             `json:"receipt_hash"`
	SigningAlg            string             `json:"signing_alg,omitempty"`
	SigningKeyPurpose     string             `json:"signing_key_purpose,omitempty"`
	SigningKeyFingerprint string             `json:"signing_key_fingerprint,omitempty"`
	Signature             string             `json:"signature,omitempty"`
}

// receiptCanonicalCore defines the exact signed/hashed canonical projection in fixed order.
type receiptCanonicalCore struct {
	SchemaVersion         int                `json:"schema_version"`
	ReceiptID             string             `json:"receipt_id"`
	EventID               string             `json:"event_id"`
	Timestamp             string             `json:"timestamp"`
	AgentID               string             `json:"agent_id,omitempty"`
	SessionID             string             `json:"session_id,omitempty"`
	Transport             string             `json:"transport"`
	ActionCategory        ActionCategory     `json:"action_category"`
	RequestedOperation    string             `json:"requested_operation"`
	Target                string             `json:"target,omitempty"`
	ArgsDigest            string             `json:"args_digest,omitempty"`
	Verdict               decision.Verdict   `json:"verdict"`
	Outcome               Outcome            `json:"outcome"`
	PolicyID              string             `json:"policy_id,omitempty"`
	RuleID                string             `json:"rule_id,omitempty"`
	ReasonCode            blockreason.Reason `json:"reason_code,omitempty"`
	Reason                string             `json:"reason,omitempty"`
	RedactedFindings      []RedactedFinding  `json:"redacted_findings,omitempty"`
	EvidenceMetadata      *EvidenceMetadata  `json:"evidence_metadata,omitempty"`
	PrevReceiptHash       string             `json:"prev_receipt_hash"`
	SigningAlg            string             `json:"signing_alg,omitempty"`
	SigningKeyPurpose     string             `json:"signing_key_purpose,omitempty"`
	SigningKeyFingerprint string             `json:"signing_key_fingerprint,omitempty"`
}

// BuildInput supplies raw decision/context metadata to construct a sanitized Receipt.
type BuildInput struct {
	EventID            string
	Timestamp          time.Time
	AgentID            string
	SessionID          string
	Transport          string
	ActionCategory     ActionCategory
	RequestedOperation string
	Target             string
	ArgsDigest         string
	Verdict            decision.Verdict
	Outcome            Outcome
	PolicyID           string
	RuleID             string
	ReasonCode         blockreason.Reason
	Reason             string
	Findings           []finding.Finding
	EvidenceMetadata   *EvidenceMetadata
	PrevReceiptHash    string
	Scanner            *scanner.Scanner
}

// Build constructs, redacts, normalizes, validates, and hashes a Receipt.
func Build(ctx context.Context, in BuildInput) (Receipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ts := in.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	eid := in.EventID
	genR, err := newID("rcp")
	if err != nil {
		return Receipt{}, err
	}
	rid := genR
	if strings.TrimSpace(eid) == "" {
		eid, err = newID("evt")
		if err != nil {
			return Receipt{}, err
		}
	}

	prevHash := strings.TrimSpace(in.PrevReceiptHash)
	if prevHash == "" {
		prevHash = GenesisReceiptHash
	}

	cat := in.ActionCategory
	if cat == "" {
		cat = InferCategory(in.Transport, in.RequestedOperation)
	}
	op := sanitizeText(ctx, in.Scanner, in.RequestedOperation)
	if op == "" {
		op = "unknown"
	}

	verdict := in.Verdict
	if !IsValidVerdict(verdict) {
		return Receipt{}, fmt.Errorf("%w: invalid verdict %q", ErrMalformedReceipt, verdict)
	}
	outcome := in.Outcome
	if outcome == "" {
		outcome = OutcomeForVerdict(verdict)
	}
	if !IsValidOutcome(outcome) {
		return Receipt{}, fmt.Errorf("%w: invalid outcome %q", ErrMalformedReceipt, outcome)
	}

	ruleID := sanitizeText(ctx, in.Scanner, in.RuleID)
	if ruleID == "" && len(in.Findings) > 0 {
		ruleID = sanitizeText(ctx, in.Scanner, in.Findings[0].RuleID)
	}

	r := Receipt{
		SchemaVersion:      CurrentSchemaVersion,
		ReceiptID:          rid,
		EventID:            eid,
		Timestamp:          ts.Format(time.RFC3339Nano),
		AgentID:            sanitizeIdentity(ctx, in.Scanner, in.AgentID),
		SessionID:          sanitizeIdentity(ctx, in.Scanner, in.SessionID),
		Transport:          sanitizeText(ctx, in.Scanner, in.Transport),
		ActionCategory:     cat,
		RequestedOperation: op,
		Target:             NormalizeTarget(ctx, in.Scanner, in.Target),
		ArgsDigest:         normalizeArgsDigest(in.ArgsDigest),
		Verdict:            verdict,
		Outcome:            outcome,
		PolicyID:           sanitizeText(ctx, in.Scanner, in.PolicyID),
		RuleID:             ruleID,
		ReasonCode:         in.ReasonCode,
		Reason:             sanitizeText(ctx, in.Scanner, in.Reason),
		RedactedFindings:   sanitizeFindings(ctx, in.Scanner, in.Findings),
		EvidenceMetadata:   cloneEvidenceMetadata(in.EvidenceMetadata),
		PrevReceiptHash:    prevHash,
	}
	if r.Transport == "" {
		r.Transport = "unknown"
	}
	if err := r.Rehash(); err != nil {
		return Receipt{}, err
	}
	if err := r.ValidateStructure(); err != nil {
		return Receipt{}, err
	}
	return r, nil
}

// FromDecision maps an enforcement/mediation Decision and ActionContext into a sanitized Receipt.
func FromDecision(ctx context.Context, d decision.Decision, category ActionCategory, op, target string, outcome Outcome, prevHash string, sc *scanner.Scanner) (Receipt, error) {
	return FromDecisionWithMetadata(ctx, d, category, op, target, outcome, prevHash, sc, nil)
}

// FromDecisionWithMetadata is FromDecision with optional structured evidence
// metadata bound into the signed canonical receipt core.
func FromDecisionWithMetadata(ctx context.Context, d decision.Decision, category ActionCategory, op, target string, outcome Outcome, prevHash string, sc *scanner.Scanner, metadata *EvidenceMetadata) (Receipt, error) {
	ac, _ := decision.ActionContextFrom(ctx)
	agentID := firstNonEmpty(d.Metadata[decision.MetaAgentID], ac.AgentID)
	sessID := firstNonEmpty(d.SessionID, ac.SessionID)
	transport := firstNonEmpty(d.Transport, ac.Transport)
	operation := firstNonEmpty(op, d.Metadata[decision.MetaAction], ac.Action)
	tgt := firstNonEmpty(target, d.Metadata[decision.MetaTarget], ac.Target)
	argsDig := firstNonEmpty(d.Metadata[decision.MetaArgsDigest], ac.ArgsDigest)
	if category == "" {
		category = InferCategory(transport, operation)
	}
	if outcome == "" {
		outcome = OutcomeForVerdict(d.Verdict)
	}
	ruleID := ""
	if len(d.Findings) > 0 {
		ruleID = d.Findings[0].RuleID
	}
	return Build(ctx, BuildInput{
		AgentID:            agentID,
		SessionID:          sessID,
		Transport:          transport,
		ActionCategory:     category,
		RequestedOperation: operation,
		Target:             tgt,
		ArgsDigest:         argsDig,
		Verdict:            d.Verdict,
		Outcome:            outcome,
		PolicyID:           d.PolicyHash,
		RuleID:             ruleID,
		ReasonCode:         d.ReasonCode,
		Reason:             d.Summary,
		Findings:           d.Findings,
		EvidenceMetadata:   metadata,
		PrevReceiptHash:    prevHash,
		Scanner:            sc,
	})
}

// CanonicalCoreBytes returns the exact deterministic UTF-8 JSON bytes of the
// receipt body used for ReceiptHash and Ed25519 signatures.
func (r Receipt) CanonicalCoreBytes() ([]byte, error) {
	var findings []RedactedFinding
	if len(r.RedactedFindings) > 0 {
		findings = r.RedactedFindings
	}
	core := receiptCanonicalCore{
		SchemaVersion:         r.SchemaVersion,
		ReceiptID:             r.ReceiptID,
		EventID:               r.EventID,
		Timestamp:             r.Timestamp,
		AgentID:               r.AgentID,
		SessionID:             r.SessionID,
		Transport:             r.Transport,
		ActionCategory:        r.ActionCategory,
		RequestedOperation:    r.RequestedOperation,
		Target:                r.Target,
		ArgsDigest:            r.ArgsDigest,
		Verdict:               r.Verdict,
		Outcome:               r.Outcome,
		PolicyID:              r.PolicyID,
		RuleID:                r.RuleID,
		ReasonCode:            r.ReasonCode,
		Reason:                r.Reason,
		RedactedFindings:      findings,
		EvidenceMetadata:      r.EvidenceMetadata,
		PrevReceiptHash:       r.PrevReceiptHash,
		SigningAlg:            r.SigningAlg,
		SigningKeyPurpose:     r.SigningKeyPurpose,
		SigningKeyFingerprint: r.SigningKeyFingerprint,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(core); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CanonicalBytes serializes the full receipt (including receipt_hash and signature) deterministically.
func (r Receipt) CanonicalBytes() ([]byte, error) {
	cp := r
	if len(cp.RedactedFindings) == 0 {
		cp.RedactedFindings = nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cp); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func receiptDomainPrefixes(schemaVersion int) (corePrefix, sigPrefix string, err error) {
	switch schemaVersion {
	case LegacySchemaVersion:
		return coreDomainPrefixV1, sigDomainPrefixV1, nil
	case CurrentSchemaVersion:
		return coreDomainPrefixV2, sigDomainPrefixV2, nil
	default:
		return "", "", fmt.Errorf("%w: got %d, want %d or %d", ErrUnsupportedSchema, schemaVersion, LegacySchemaVersion, CurrentSchemaVersion)
	}
}

// ComputeHash calculates the canonical "sha256:<hex>" receipt_hash for r.
func (r Receipt) ComputeHash() (string, error) {
	core, err := r.CanonicalCoreBytes()
	if err != nil {
		return "", err
	}
	corePrefix, _, err := receiptDomainPrefixes(r.SchemaVersion)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(corePrefix))
	_, _ = h.Write(core)
	return signing.FingerprintAlgorithm + ":" + hex.EncodeToString(h.Sum(nil)), nil
}

// Rehash recomputes and stores ReceiptHash on r.
func (r *Receipt) Rehash() error {
	h, err := r.ComputeHash()
	if err != nil {
		return err
	}
	r.ReceiptHash = h
	return nil
}

// ValidateStructure verifies schema version, mandatory fields, timestamps,
// verdict/outcome enums, hash syntax, signature metadata consistency, and
// absence of raw secret literals without checking an external key signature.
func (r Receipt) ValidateStructure() error {
	if _, _, err := receiptDomainPrefixes(r.SchemaVersion); err != nil {
		return err
	}
	if r.SchemaVersion == LegacySchemaVersion && r.EvidenceMetadata != nil {
		return fmt.Errorf("%w: evidence_metadata requires schema_version %d", ErrMalformedReceipt, CurrentSchemaVersion)
	}
	if err := validateEvidenceMetadata(r.EvidenceMetadata); err != nil {
		return err
	}
	if strings.TrimSpace(r.ReceiptID) == "" || strings.TrimSpace(r.EventID) == "" {
		return fmt.Errorf("%w: receipt_id and event_id are required", ErrMalformedReceipt)
	}
	if strings.TrimSpace(r.Transport) == "" || strings.TrimSpace(r.RequestedOperation) == "" {
		return fmt.Errorf("%w: transport and requested_operation are required", ErrMalformedReceipt)
	}
	if !IsValidCategory(r.ActionCategory) {
		return fmt.Errorf("%w: invalid action_category %q", ErrMalformedReceipt, r.ActionCategory)
	}
	if !IsValidVerdict(r.Verdict) {
		return fmt.Errorf("%w: invalid verdict %q", ErrMalformedReceipt, r.Verdict)
	}
	if !IsValidOutcome(r.Outcome) {
		return fmt.Errorf("%w: invalid outcome %q", ErrMalformedReceipt, r.Outcome)
	}
	if !strings.HasSuffix(r.Timestamp, "Z") {
		return fmt.Errorf("%w: timestamp %q must be UTC with Z suffix", ErrMalformedReceipt, r.Timestamp)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.Timestamp); err != nil {
		return fmt.Errorf("%w: timestamp %q invalid RFC3339: %w", ErrMalformedReceipt, r.Timestamp, err)
	}
	if _, _, err := signing.ParseFingerprint(r.PrevReceiptHash); err != nil {
		return fmt.Errorf("%w: prev_receipt_hash: %w", ErrMalformedReceipt, err)
	}
	if _, _, err := signing.ParseFingerprint(r.ReceiptHash); err != nil {
		return fmt.Errorf("%w: receipt_hash: %w", ErrMalformedReceipt, err)
	}
	if r.ArgsDigest != "" {
		if _, _, err := signing.ParseFingerprint(r.ArgsDigest); err != nil {
			return fmt.Errorf("%w: args_digest: %w", ErrMalformedReceipt, err)
		}
	}
	if err := r.validateSecretSafety(); err != nil {
		return err
	}

	hasSigMeta := r.SigningAlg != "" || r.SigningKeyPurpose != "" || r.SigningKeyFingerprint != "" || r.Signature != ""
	if hasSigMeta {
		if r.SigningAlg != SigningAlgEd25519 {
			return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, r.SigningAlg)
		}
		if r.SigningKeyPurpose != string(signing.PurposeReceiptSigning) {
			return fmt.Errorf("%w: got %q, want %q", ErrWrongKeyPurpose, r.SigningKeyPurpose, signing.PurposeReceiptSigning)
		}
		if _, _, err := signing.ParseFingerprint(r.SigningKeyFingerprint); err != nil {
			return fmt.Errorf("%w: signing_key_fingerprint: %w", ErrMalformedReceipt, err)
		}
		if strings.TrimSpace(r.Signature) == "" {
			return fmt.Errorf("%w: missing signature with signing metadata present", ErrSignatureInvalid)
		}
	}

	expectedHash, err := r.ComputeHash()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(r.ReceiptHash), []byte(expectedHash)) != 1 {
		return fmt.Errorf("%w: stored %s != computed %s", ErrDigestMismatch, r.ReceiptHash, expectedHash)
	}
	return nil
}

// DecodeStrict parses and validates a Receipt JSON object while rejecting
// unknown fields, duplicate/case-folded keys, unsafe integers, and trailing data.
func DecodeStrict(raw []byte) (Receipt, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Receipt{}, fmt.Errorf("%w: empty receipt JSON", ErrMalformedReceipt)
	}
	if len(trimmed) > maxReceiptBytes {
		return Receipt{}, fmt.Errorf("%w: receipt exceeds %d byte cap", ErrMalformedReceipt, maxReceiptBytes)
	}
	if err := jsonscan.ValidateFoldedKeys(trimmed, jsonscan.MaxNestingDepth); err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrMalformedReceipt, err)
	}
	if err := jsonscan.RejectUnsafeNumbers(trimmed); err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrMalformedReceipt, err)
	}

	// Pre-extract schema_version and signing_alg before strict field rejection so
	// unknown fields in future schema versions report ErrUnsupportedSchema cleanly.
	var probe struct {
		SchemaVersion int    `json:"schema_version"`
		SigningAlg    string `json:"signing_alg"`
	}
	if err := json.Unmarshal(trimmed, &probe); err == nil {
		if probe.SchemaVersion != 0 {
			if _, _, verr := receiptDomainPrefixes(probe.SchemaVersion); verr != nil {
				return Receipt{}, verr
			}
		}
		if probe.SigningAlg != "" && probe.SigningAlg != SigningAlgEd25519 {
			return Receipt{}, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, probe.SigningAlg)
		}
	}

	if err := jsonscan.RejectNonCanonicalFields(trimmed, new(Receipt)); err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrMalformedReceipt, err)
	}

	var r Receipt
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrMalformedReceipt, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return Receipt{}, fmt.Errorf("%w: trailing JSON data", ErrMalformedReceipt)
	} else if !errors.Is(err, io.EOF) {
		return Receipt{}, fmt.Errorf("%w: %w", ErrMalformedReceipt, err)
	}
	if err := r.ValidateStructure(); err != nil {
		return Receipt{}, err
	}
	return r, nil
}

// IsSigned reports whether r carries Ed25519 signature metadata.
func (r Receipt) IsSigned() bool {
	return r.Signature != "" || r.SigningAlg != "" || r.SigningKeyFingerprint != ""
}

// IsValidVerdict reports whether v is one of Watchman's 6 valid verdicts.
func IsValidVerdict(v decision.Verdict) bool {
	switch v {
	case decision.VerdictAllow, decision.VerdictWarn, decision.VerdictBlock,
		decision.VerdictRequireApproval, decision.VerdictContain, decision.VerdictKillSwitch:
		return true
	default:
		return false
	}
}

// IsValidOutcome reports whether o is a recognized Receipt Outcome.
func IsValidOutcome(o Outcome) bool {
	switch o {
	case OutcomeIntended, OutcomeAllowed, OutcomeBlocked, OutcomeApprovalRequired,
		OutcomeContained, OutcomeKillSwitched, OutcomeExecuted, OutcomeExecutionFailed:
		return true
	default:
		return false
	}
}

// IsValidCategory reports whether c is a recognized ActionCategory.
func IsValidCategory(c ActionCategory) bool {
	switch c {
	case CategoryNetworkEgress, CategoryMCPMediation, CategoryA2AMediation,
		CategoryToolInvocation, CategoryWebSocketFrame, CategoryProcessExec,
		CategoryApprovalLife, CategoryContainmentLife, CategoryKillSwitchLife,
		CategoryPolicyEnforce, CategoryOperatorRecord:
		return true
	default:
		return false
	}
}

// OutcomeForVerdict maps a Verdict to its corresponding default Outcome.
func OutcomeForVerdict(v decision.Verdict) Outcome {
	switch v {
	case decision.VerdictAllow, decision.VerdictWarn:
		return OutcomeAllowed
	case decision.VerdictRequireApproval:
		return OutcomeApprovalRequired
	case decision.VerdictContain:
		return OutcomeContained
	case decision.VerdictKillSwitch:
		return OutcomeKillSwitched
	default:
		return OutcomeBlocked
	}
}

// InferCategory infers an ActionCategory from transport and requested operation.
func InferCategory(transport, operation string) ActionCategory {
	t := strings.ToLower(strings.TrimSpace(transport))
	op := strings.ToLower(strings.TrimSpace(operation))
	switch {
	case strings.HasPrefix(t, "a2a") || strings.Contains(op, "a2a"):
		return CategoryA2AMediation
	case strings.HasPrefix(t, "mcp"):
		if strings.HasPrefix(op, "tools/call") {
			return CategoryToolInvocation
		}
		return CategoryMCPMediation
	case strings.HasPrefix(t, "ws") || strings.Contains(t, "websocket"):
		return CategoryWebSocketFrame
	case t == "subprocess" || op == "exec":
		return CategoryProcessExec
	case t == "fetch" || t == "forward" || t == "connect":
		return CategoryNetworkEgress
	case strings.Contains(op, "killswitch"):
		return CategoryKillSwitchLife
	case strings.Contains(op, "contain"):
		return CategoryContainmentLife
	case strings.Contains(op, "approv"):
		return CategoryApprovalLife
	case t == "operator" || t == "cli":
		return CategoryOperatorRecord
	default:
		return CategoryPolicyEnforce
	}
}

// NormalizeTarget normalizes URLs, host:port pairs, and path identifiers while
// stripping embedded credentials and sensitive query parameters.
func NormalizeTarget(ctx context.Context, sc *scanner.Scanner, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		if norm := normalize.URLInput(trimmed); norm != "" {
			trimmed = norm
		}
		safe := redact.URL(trimmed)
		if sc != nil {
			red, _ := redact.StringWithScanner(ctx, sc, safe)
			return scrubKnownSecrets(red)
		}
		return scrubKnownSecrets(safe)
	}
	scrubbed := redactQueryTokensInText(trimmed)
	return sanitizeText(ctx, sc, scrubbed)
}

func sanitizeIdentity(ctx context.Context, sc *scanner.Scanner, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lowerRaw := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerRaw, "authorization:") ||
		strings.HasPrefix(lowerRaw, "bearer ") ||
		strings.HasPrefix(lowerRaw, "basic ") ||
		rawSecretPattern.MatchString(trimmed) {
		return "[REDACTED]"
	}
	cleaned := sanitizeText(ctx, sc, trimmed)
	if strings.Contains(strings.ToLower(cleaned), "authorization:") || rawSecretPattern.MatchString(cleaned) {
		return "[REDACTED]"
	}
	return cleaned
}

func sanitizeText(ctx context.Context, sc *scanner.Scanner, raw string) string {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	scrubbed := scrubKnownSecrets(trimmed)
	cleaned := redact.SanitizeLogString(scrubbed)
	if cleaned == "" {
		return ""
	}
	if sc != nil {
		cleaned, _ = redact.StringWithScanner(ctx, sc, cleaned)
	}
	cleaned = scrubKnownSecrets(cleaned)
	if len(cleaned) > 1024 {
		cut := 1024
		for cut > 0 && !utf8.RuneStart(cleaned[cut]) {
			cut--
		}
		return cleaned[:cut] + "..."
	}
	return cleaned
}

func sanitizeFindings(ctx context.Context, sc *scanner.Scanner, fs []finding.Finding) []RedactedFinding {
	if len(fs) == 0 {
		return nil
	}
	out := make([]RedactedFinding, 0, len(fs))
	for _, f := range fs {
		ev := sanitizeText(ctx, sc, f.RedactedEvidence)
		if ev != "" && rawSecretPattern.MatchString(ev) {
			ev = finding.RedactValue(ev)
		}
		id := sanitizeText(ctx, nil, f.ID)
		if id == "" {
			id = finding.DeterministicID(f.Scanner, f.RuleID, f.Location)
		}
		out = append(out, RedactedFinding{
			ID:               id,
			Scanner:          sanitizeText(ctx, nil, f.Scanner),
			RuleID:           sanitizeText(ctx, sc, f.RuleID),
			Category:         sanitizeText(ctx, nil, string(f.Category)),
			Severity:         sanitizeText(ctx, nil, f.Severity),
			Action:           sanitizeText(ctx, nil, f.Action),
			Location:         sanitizeText(ctx, sc, f.Location),
			Reason:           sanitizeText(ctx, sc, f.Reason),
			RedactedEvidence: ev,
			Immutable:        f.Immutable,
		})
	}
	return out
}

func redactQueryTokensInText(s string) string {
	idx := strings.IndexByte(s, '?')
	if idx < 0 || idx+1 >= len(s) {
		return s
	}
	base, query := s[:idx], s[idx+1:]
	parts := strings.Split(query, "&")
	changed := false
	for i, part := range parts {
		k, _, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "password") ||
			strings.Contains(lk, "passwd") || lk == "api_key" || lk == "apikey" || lk == "auth" ||
			lk == "credential" || lk == "private_key" || lk == "sig" || lk == "key" {
			parts[i] = k + "=[REDACTED]"
			changed = true
		}
	}
	if !changed {
		return s
	}
	return base + "?" + strings.Join(parts, "&")
}

// rawSecretPattern catches high-confidence raw secret/key patterns as defense in depth
// even when callers invoke Build or DecodeStrict without an initialized Scanner.
var rawSecretPattern = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{12,}|sk-proj-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|authorization:\s*(?:bearer|basic)\s+\S+|bearer\s+[A-Za-z0-9._~+/=-]{20,})`)

func scrubKnownSecrets(s string) string {
	return rawSecretPattern.ReplaceAllStringFunc(s, func(m string) string {
		return finding.RedactValue(m)
	})
}

func cloneEvidenceMetadata(m *EvidenceMetadata) *EvidenceMetadata {
	if m == nil {
		return nil
	}
	cp := *m
	return &cp
}

func validateEvidenceMetadata(m *EvidenceMetadata) error {
	if m == nil {
		return nil
	}
	if m.Version != EvidenceMetadataVersion {
		return fmt.Errorf("%w: evidence_metadata version %d, want %d", ErrUnsupportedSchema, m.Version, EvidenceMetadataVersion)
	}
	switch m.Finalization {
	case FinalizationRemoteDeliveryFailure:
		if strings.TrimSpace(m.SupersedesReceiptID) == "" || len(m.SupersedesReceiptID) > 128 {
			return fmt.Errorf("%w: evidence_metadata.supersedes_receipt_id is required", ErrMalformedReceipt)
		}
		if _, _, err := signing.ParseFingerprint(m.SupersedesReceiptHash); err != nil {
			return fmt.Errorf("%w: evidence_metadata.supersedes_receipt_hash: %w", ErrMalformedReceipt, err)
		}
	default:
		return fmt.Errorf("%w: unsupported evidence_metadata.finalization %q", ErrMalformedReceipt, m.Finalization)
	}
	if m.DeliveryPolicy != "" && m.DeliveryPolicy != "fail_closed" && m.DeliveryPolicy != "best_effort" {
		return fmt.Errorf("%w: unsupported evidence_metadata.delivery_policy %q", ErrMalformedReceipt, m.DeliveryPolicy)
	}
	for _, s := range []string{m.Finalization, m.SupersedesReceiptID, m.SupersedesReceiptHash, m.DeliveryPolicy} {
		if strings.ContainsAny(s, "\r\n\t ") {
			return fmt.Errorf("%w: non-canonical whitespace in evidence_metadata", ErrMalformedReceipt)
		}
	}
	return nil
}

func (r Receipt) validateSecretSafety() error {
	fields := []string{
		r.AgentID,
		r.SessionID,
		r.Transport,
		r.RequestedOperation,
		r.Target,
		r.RuleID,
		r.Reason,
		r.PolicyID,
	}
	if r.EvidenceMetadata != nil {
		fields = append(fields, r.EvidenceMetadata.Finalization, r.EvidenceMetadata.SupersedesReceiptID, r.EvidenceMetadata.SupersedesReceiptHash, r.EvidenceMetadata.DeliveryPolicy)
	}
	fields = append(fields, fsStrings(r.RedactedFindings)...)
	for _, val := range fields {
		if val != "" && rawSecretPattern.MatchString(val) {
			return fmt.Errorf("%w: sensitive token shape found in receipt field", ErrSecretLeak)
		}
	}
	return nil
}

func fsStrings(fs []RedactedFinding) []string {
	if len(fs) == 0 {
		return nil
	}
	out := make([]string, 0, len(fs)*3)
	for _, f := range fs {
		out = append(out, f.Location, f.Reason, f.RedactedEvidence)
	}
	return out
}

func normalizeArgsDigest(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 64 {
		var buf [32]byte
		if _, err := hex.Decode(buf[:], []byte(s)); err == nil {
			return signing.FingerprintAlgorithm + ":" + strings.ToLower(s)
		}
	}
	return s
}

func newID(prefix string) (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate %s id: %w", prefix, err)
	}
	return prefix + "_" + hex.EncodeToString(raw[:]), nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
