// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"fmt"
)

// KeyPurpose identifies the authorized cryptographic purpose of a signing key.
type KeyPurpose string

const (
	PurposeReceiptSigning            KeyPurpose = "receipt-signing"
	PurposeContractCompileSigning    KeyPurpose = "contract-compile-signing"
	PurposeContractActivationSigning KeyPurpose = "contract-activation-signing"
	PurposeRulesOfficialSigning      KeyPurpose = "rules-official-signing"
	PurposeRosterRoot                KeyPurpose = "roster-root"
	PurposeRecoveryRoot              KeyPurpose = "recovery-root"
	PurposePolicyBundleSigning       KeyPurpose = "policy-bundle-signing"
	PurposePolicyBundleRollback      KeyPurpose = "policy-bundle-rollback"
	PurposeRemoteKillSigning         KeyPurpose = "remote-kill-signing"
	PurposeTrustRootRotation         KeyPurpose = "trust-root-rotation"
	PurposeAuditBatchSigning         KeyPurpose = "audit-batch-signing"
	PurposeEnrollmentTokenSigning    KeyPurpose = "enrollment-token-signing"
	PurposeFleetReportSigning        KeyPurpose = "fleet-report-signing"
	PurposeCoverageCertSigning       KeyPurpose = "coverage-cert-signing"
	PurposeMCPResetAuthority         KeyPurpose = "mcp-reset-authority"
)

// ErrUnknownKeyPurpose reports an unrecognized KeyPurpose value.
var ErrUnknownKeyPurpose = errors.New("unknown key_purpose")

var knownPurposes = [...]KeyPurpose{
	PurposeReceiptSigning,
	PurposeContractCompileSigning,
	PurposeContractActivationSigning,
	PurposeRulesOfficialSigning,
	PurposeRosterRoot,
	PurposeRecoveryRoot,
	PurposePolicyBundleSigning,
	PurposePolicyBundleRollback,
	PurposeRemoteKillSigning,
	PurposeTrustRootRotation,
	PurposeAuditBatchSigning,
	PurposeEnrollmentTokenSigning,
	PurposeFleetReportSigning,
	PurposeCoverageCertSigning,
	PurposeMCPResetAuthority,
}

var knownPurposeSet = func() map[KeyPurpose]struct{} {
	m := make(map[KeyPurpose]struct{}, len(knownPurposes))
	for _, p := range knownPurposes {
		m[p] = struct{}{}
	}
	return m
}()

// String returns the canonical wire form of p.
func (p KeyPurpose) String() string {
	return string(p)
}

// Validate checks whether p is a recognized KeyPurpose.
func (p KeyPurpose) Validate() error {
	if _, ok := knownPurposeSet[p]; ok {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrUnknownKeyPurpose, string(p))
}

// IsRoot reports whether p is a deployment-local trust root purpose.
func (p KeyPurpose) IsRoot() bool {
	return p == PurposeRosterRoot || p == PurposeRecoveryRoot
}

// KnownPurposes returns a copy of all valid KeyPurpose values in canonical order.
func KnownPurposes() []KeyPurpose {
	out := make([]KeyPurpose, len(knownPurposes))
	copy(out, knownPurposes[:])
	return out
}
