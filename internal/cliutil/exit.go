// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package cliutil provides shared helpers used across Watchman CLI subpackages.
package cliutil

import (
	"errors"
	"strconv"
)

// Watchman CLI exit codes are part of the stable operator contract.
const (
	ExitOK         = 0
	ExitGeneral    = 1
	ExitConfig     = 2
	ExitSecurity   = 3
	ExitSubprocess = 10
)

// ExitError attaches a process exit code to an error.
type ExitError struct {
	Err  error
	Code int
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return "exit code " + strconv.Itoa(e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// ExitCodeError wraps err with code. It returns nil if err is nil.
func ExitCodeError(code int, err error) error {
	if err == nil {
		return nil
	}
	return &ExitError{Err: err, Code: code}
}

// ExitCodeOf extracts an explicit ExitError code or defaults to ExitGeneral.
func ExitCodeOf(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return ExitGeneral
}
