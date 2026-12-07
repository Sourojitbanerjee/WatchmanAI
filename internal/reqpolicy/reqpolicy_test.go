// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package reqpolicy

import (
	"net/http"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func TestRequestPolicyMethodOverrideGraphQLAndPathNorm(t *testing.T) {
	t.Parallel()

	rp := &config.RequestPolicy{
		Enabled:      true,
		OnParseError: config.ActionBlock,
		Rules: []config.RequestPolicyRule{
			{
				Name: "block-admin-delete",
				Route: config.RequestPolicyRoute{
					Hosts:      []string{"api.example.com"},
					Methods:    []string{"DELETE"},
					PathPrefix: "/v1/admin",
				},
				Action: config.ActionBlock,
			},
			{
				Name: "block-gql-drop-mutation",
				Route: config.RequestPolicyRoute{
					Hosts:      []string{"api.example.com"},
					PathPrefix: "/graphql",
				},
				GraphQLOperation:    "mutation",
				GraphQLFieldPattern: `^(?:delete|drop)`,
				Action:              config.ActionBlock,
			},
		},
	}

	m, err := NewMatcher(rp)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	// Bypass attempt via multi-encoded dot-segment path + X-HTTP-Method-Override.
	hdrs := http.Header{"X-HTTP-Method-Override": {"DELETE"}}
	d1 := m.Evaluate("api.example.com", http.MethodPost, "/v1/public/%252e%252e/admin/users", hdrs, nil, "forward")
	if d1.Verdict != decision.VerdictBlock {
		t.Fatalf("expected override + path normalization block, got %+v", d1)
	}

	// GraphQL dangerous mutation blocked.
	dGQL := m.Evaluate("api.example.com", http.MethodPost, "/graphql", http.Header{"Content-Type": {"application/json"}}, []byte(`{"query":"mutation { deleteAccount(id: 1) { ok } }"}`), "forward")
	if dGQL.Verdict != decision.VerdictBlock {
		t.Fatalf("expected GraphQL mutation block, got %+v", dGQL)
	}

	// Benign GraphQL query passes.
	dOK := m.Evaluate("api.example.com", http.MethodPost, "/graphql", http.Header{"Content-Type": {"application/json"}}, []byte(`{"query":"query { viewer { login } }"}`), "forward")
	if dOK.Verdict != decision.VerdictAllow {
		t.Fatalf("expected benign GraphQL query allowed, got %+v", dOK)
	}
}
