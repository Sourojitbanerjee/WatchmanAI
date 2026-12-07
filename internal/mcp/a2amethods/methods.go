// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package a2amethods provides the canonical inventory of Agent-to-Agent (A2A)
// JSON-RPC method names used across Watchman request classification and policy.
package a2amethods

import "strings"

// Known returns a copy of all recognized A2A JSON-RPC methods.
func Known() map[string]bool {
	out := make(map[string]bool, len(known))
	for m := range known {
		out[m] = true
	}
	return out
}

// Is reports whether method is a recognized A2A method (case-insensitive).
func Is(method string) bool {
	_, ok := Canonical(method)
	return ok
}

// Canonical resolves method to its canonical A2A spelling when recognized.
func Canonical(method string) (string, bool) {
	if known[method] {
		return method, true
	}
	c, ok := canonicalByLower[strings.ToLower(strings.TrimSpace(method))]
	return c, ok
}

var canonicalByLower = func() map[string]string {
	m := make(map[string]string, len(known))
	for k := range known {
		m[strings.ToLower(k)] = k
	}
	return m
}()

var known = map[string]bool{
	"SendMessage":                      true,
	"SendStreamingMessage":             true,
	"GetTask":                          true,
	"ListTasks":                        true,
	"CancelTask":                       true,
	"SubscribeToTask":                  true,
	"CreateTaskPushNotificationConfig": true,
	"GetTaskPushNotificationConfig":    true,
	"ListTaskPushNotificationConfigs":  true,
	"DeleteTaskPushNotificationConfig": true,
	"GetExtendedAgentCard":             true,

	"message/send":                        true,
	"message/stream":                      true,
	"tasks/get":                           true,
	"tasks/list":                          true,
	"tasks/cancel":                        true,
	"tasks/resubscribe":                   true,
	"tasks/pushNotificationConfig/set":    true,
	"tasks/pushNotificationConfig/get":    true,
	"tasks/pushNotificationConfig/list":   true,
	"tasks/pushNotificationConfig/delete": true,
	"agent/getAuthenticatedExtendedCard":  true,
}
