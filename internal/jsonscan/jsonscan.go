// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package jsonscan provides strict JSON key, nesting, numeric-precision, and
// canonical struct-field validation to prevent parser-differential smuggling.
package jsonscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// ErrDuplicateKey reports duplicate or case-folded duplicate object keys.
	ErrDuplicateKey = fmt.Errorf("duplicate object key")
	// ErrCaseFoldedKey reports a noncanonical case-folded alias of a schema key.
	ErrCaseFoldedKey = errors.New("case-folded object key alias")
	// ErrTrailingTokens reports trailing tokens after the first JSON document.
	ErrTrailingTokens = errors.New("trailing tokens after JSON value")
)

const (
	// MaxNestingDepth caps JSON nesting to avoid stack blowups across verifiers.
	MaxNestingDepth = 128
	// MaxDecoderNestingDepth matches standard Go decoder recursion bounds.
	MaxDecoderNestingDepth = 10000
	// MaxExactJSONInteger is IEEE-754 float64 exact integer range (2^53 - 1).
	MaxExactJSONInteger = 1<<53 - 1
)

// RejectDuplicateKeys rejects duplicate object keys across valid UTF-8 JSON.
// It fails closed on malformed JSON, trailing tokens, and invalid UTF-8.
func RejectDuplicateKeys(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := check(dec, tok, 0, MaxNestingDepth, false); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTrailingTokens, err)
		}
		return ErrTrailingTokens
	}
	return nil
}

// ValidateKeys checks exact key uniqueness and nesting depth up to maxDepth.
func ValidateKeys(data []byte, maxDepth int) error {
	return validateKeys(data, maxDepth, false)
}

// ValidateFoldedKeys checks case-folded key uniqueness and nesting depth up to maxDepth.
func ValidateFoldedKeys(data []byte, maxDepth int) error {
	return validateKeys(data, maxDepth, true)
}

func validateKeys(data []byte, maxDepth int, folded bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := check(dec, tok, 0, maxDepth, folded); err != nil {
		return err
	}
	if !utf8.Valid(data) {
		return errors.New("JSON is not valid UTF-8")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTrailingTokens, err)
		}
		return ErrTrailingTokens
	}
	return nil
}

// FoldKey normalizes key using the pinned Unicode simple-fold equivalence table.
func FoldKey(key string) string {
	return strings.Map(func(r rune) rune {
		if folded, ok := keyFoldTable[r]; ok {
			return folded
		}
		return r
	}, key)
}

var keyFoldTable = func() map[rune]rune {
	result := make(map[rune]rune)
	for _, group := range strings.Fields(KeyFoldGroups) {
		chars := []rune(group)
		for _, char := range chars {
			result[char] = chars[0]
		}
	}
	return result
}()

// HasKeyAlias reports whether object contains a noncanonical folded alias of field.
func HasKeyAlias[V any](object map[string]V, field string) bool {
	for key := range object {
		if key != field && FoldKey(key) == FoldKey(field) {
			return true
		}
	}
	return false
}

// RejectCaseFoldedAliases rejects any top-level object key that case-folds to an allowed key.
func RejectCaseFoldedAliases(data []byte, allowedKeys ...string) error {
	if len(allowedKeys) == 0 {
		return errors.New("allowed JSON schema keys are required")
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON is not valid UTF-8")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	if object == nil {
		return errors.New("JSON value must be an object")
	}
	for key := range object {
		for _, allowed := range allowedKeys {
			if key != allowed && FoldKey(key) == FoldKey(allowed) {
				return fmt.Errorf("%w: %q aliases %q (case-insensitive)", ErrCaseFoldedKey, key, allowed)
			}
		}
	}
	return nil
}

func check(dec *json.Decoder, tok json.Token, depth, maxDepth int, folded bool) error {
	if depth > maxDepth {
		return fmt.Errorf("JSON nesting exceeds maximum depth %d (depth limit)", maxDepth)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= MaxDecoderNestingDepth {
		return fmt.Errorf("JSON nesting exceeds maximum depth %d (depth limit)", MaxDecoderNestingDepth)
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("object key is not a string")
			}
			identity := key
			if folded {
				identity = FoldKey(key)
			}
			if previous, dup := seen[identity]; dup {
				if previous != key {
					return fmt.Errorf("%w: %q and %q collide (case-insensitive)", ErrDuplicateKey, previous, key)
				}
				return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[identity] = key
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := check(dec, valTok, depth+1, maxDepth, folded); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := check(dec, valTok, depth+1, maxDepth, folded); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

// RejectUnsafeNumbers rejects JSON numbers outside the cross-language exact integer range.
func RejectUnsafeNumbers(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		number, ok := tok.(json.Number)
		if !ok {
			continue
		}
		value, err := strconv.ParseFloat(string(number), 64)
		if err != nil {
			return fmt.Errorf("invalid JSON number %q: %w", number, err)
		}
		if math.Abs(value) > MaxExactJSONInteger {
			return fmt.Errorf("JSON number %q exceeds cross-language exact range", number)
		}
	}
}
