// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package certgen

import (
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerateCALeafSaveLoadAndLRUCache(t *testing.T) {
	t.Parallel()

	ca, key, _, err := GenerateCA("Watchman Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if !ca.IsCA || !ca.MaxPathLenZero {
		t.Fatalf("unexpected CA constraints: IsCA=%v MaxPathLenZero=%v", ca.IsCA, ca.MaxPathLenZero)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")
	if err := SaveCA(certPath, keyPath, ca, key, false); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	if err := SaveCA(certPath, keyPath, ca, key, false); err == nil {
		t.Fatal("expected SaveCA refuse overwrite without force")
	}
	loadedCert, loadedKey, err := LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}

	cc, err := NewCertCache(loadedCert, loadedKey, time.Hour, 2)
	if err != nil {
		t.Fatalf("NewCertCache: %v", err)
	}

	leafA, err := cc.GetCertificate("api.example.com")
	if err != nil {
		t.Fatalf("GetCertificate api.example.com: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(loadedCert)
	if _, err := leafA.Leaf.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: pool}); err != nil {
		t.Fatalf("leaf verification failed: %v", err)
	}

	// Same host hits cache, third host evicts LRU cleanly bounded at maxSize=2.
	leafA2, _ := cc.GetCertificate("api.example.com")
	if leafA2 != leafA {
		t.Fatal("expected cached leaf certificate pointer reuse")
	}
	_, _ = cc.GetCertificate("127.0.0.1")
	_, _ = cc.GetCertificate("cdn.example.com")
	if cc.Len() != 2 {
		t.Fatalf("cache len = %d, want bounded 2", cc.Len())
	}
}
