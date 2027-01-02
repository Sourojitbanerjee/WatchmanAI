// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Command watchman-verifier is a minimal, standalone, offline verifier for
// Watchman evidence directories, action receipts (v1/v2), and DSSE/in-toto
// envelopes. It imports no proxy, HTTP server, scanner, or subprocess packages.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func main() {
	var (
		pubPath      string
		requireSig   bool
		envelopeMode bool
		jsonOut      bool
	)
	flag.StringVar(&pubPath, "pub", "", "trusted Ed25519 public key file path")
	flag.BoolVar(&requireSig, "require-signature", false, "require valid cryptographic signature")
	flag.BoolVar(&envelopeMode, "envelope", false, "verify a DSSE v1 / in-toto Statement v1 JSON file")
	flag.BoolVar(&jsonOut, "json", false, "emit structured JSON result")
	flag.Usage = func() {
		_, _ = fmt.Fprintf(os.Stderr, "usage: watchman-verifier [flags] <evidence-dir-or-file>\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	target := flag.Arg(0)

	var trusted []ed25519.PublicKey
	if pubPath != "" {
		pub, err := signing.LoadPublicKey(pubPath)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "watchman-verifier: load public key: %v\n", err)
			os.Exit(2)
		}
		trusted = append(trusted, pub)
	}

	if envelopeMode {
		raw, err := securefile.Read(target, securefile.Options{MaxBytes: 4 * 1024 * 1024, RejectSymlink: true})
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "watchman-verifier: read envelope: %v\n", err)
			os.Exit(2)
		}
		var env evidence.DSSEEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "watchman-verifier: decode envelope: %v\n", err)
			os.Exit(2)
		}
		stmt, keyID, err := evidence.VerifyDSSEEnvelope(env, trusted)
		if err != nil {
			if jsonOut {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "INVALID", "error": err.Error()})
			} else {
				_, _ = fmt.Fprintf(os.Stderr, "INVALID: %v\n", err)
			}
			os.Exit(1)
		}
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"status":     "VALID",
				"keyid":      keyID,
				"receipt_id": stmt.Predicate.ReceiptID,
				"verdict":    stmt.Predicate.Verdict,
				"outcome":    stmt.Predicate.Outcome,
			})
		} else {
			fmt.Printf("VALID envelope keyid=%s receipt_id=%s verdict=%s outcome=%s\n",
				keyID, stmt.Predicate.ReceiptID, stmt.Predicate.Verdict, stmt.Predicate.Outcome)
		}
		return
	}

	res, err := evidence.VerifyPath(target, evidence.VerifyOptions{
		TrustedPublicKeys: trusted,
		RequireSignature:  requireSig,
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "watchman-verifier: %v\n", err)
		os.Exit(2)
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Printf("%s: %s (total=%d valid=%d invalid=%d)\n",
			res.Status, res.Summary, res.TotalEvents, res.VerifiedEvents, res.InvalidEvents)
	}
	if res.Status != evidence.StatusValid {
		os.Exit(1)
	}
}
