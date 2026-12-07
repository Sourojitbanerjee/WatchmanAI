// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package certgen manages Watchman's local ECDSA P-256 CA lifecycle and
// bounded LRU leaf-certificate cache for optional TLS CONNECT interception.
package certgen

import (
	"bytes"
	"container/list"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const serialBits = 128

// GenerateCA mints a self-signed ECDSA P-256 CA certificate constrained to leaf signing (MaxPathLen=0).
func GenerateCA(org string, validity time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if validity <= 0 {
		return nil, nil, nil, errors.New("CA validity must be positive")
	}
	if org == "" {
		org = "Watchman"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate CA serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1))

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{org},
			CommonName:   "Watchman Local Inspection CA",
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, pemBytes, nil
}

// GenerateLeaf signs a server TLS leaf certificate for host (DNS name or IP) valid for ttl.
func GenerateLeaf(ca *x509.Certificate, caKey crypto.PrivateKey, host string, ttl time.Duration) (*tls.Certificate, error) {
	if ca == nil || caKey == nil {
		return nil, errors.New("CA certificate and key are required")
	}
	if host == "" {
		return nil, errors.New("leaf host must not be empty")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return nil, fmt.Errorf("generate leaf serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1))

	now := time.Now()
	notAfter := now.Add(ttl)
	if ca.NotAfter.Before(notAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %q: %w", host, err)
	}
	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, ca.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}, nil
}

// SaveCA persists CA cert and key to disk, refusing to overwrite existing files unless force is true.
func SaveCA(certPath, keyPath string, cert *x509.Certificate, key *ecdsa.PrivateKey, force bool) error {
	if cert == nil || key == nil {
		return errors.New("CA certificate and key are required")
	}
	certClean := filepath.Clean(certPath)
	keyClean := filepath.Clean(keyPath)
	if !force {
		if _, err := os.Stat(certClean); err == nil {
			return fmt.Errorf("CA cert already exists at %s (pass --force to overwrite)", certClean)
		}
		if _, err := os.Stat(keyClean); err == nil {
			return fmt.Errorf("CA key already exists at %s (pass --force to overwrite)", keyClean)
		}
	}
	if err := os.MkdirAll(filepath.Dir(certClean), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyClean), 0o750); err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certClean, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyClean, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

// LoadCA reads and validates an existing PEM CA certificate + private key pair.
func LoadCA(certPath, keyPath string) (*x509.Certificate, crypto.PrivateKey, error) {
	certBytes, err := os.ReadFile(filepath.Clean(certPath))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyBytes, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("load CA key pair: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, nil, errors.New("loaded certificate is not a CA")
	}
	return cert, pair.PrivateKey, nil
}

// CertCache maintains a bounded LRU cache of minted leaf certificates.
type CertCache struct {
	ca      *x509.Certificate
	caKey   crypto.PrivateKey
	ttl     time.Duration
	maxSize int

	mu      sync.Mutex
	items   map[string]*list.Element
	evictLL *list.List
}

type cacheEntry struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

// NewCertCache initializes a bounded LRU leaf-certificate cache.
func NewCertCache(ca *x509.Certificate, caKey crypto.PrivateKey, ttl time.Duration, maxSize int) (*CertCache, error) {
	if ca == nil || caKey == nil {
		return nil, errors.New("CertCache requires non-nil CA")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if maxSize <= 0 {
		maxSize = 1000
	}
	return &CertCache{
		ca:      ca,
		caKey:   caKey,
		ttl:     ttl,
		maxSize: maxSize,
		items:   make(map[string]*list.Element),
		evictLL: list.New(),
	}, nil
}

// GetCertificate returns a cached or newly signed leaf certificate for host.
func (c *CertCache) GetCertificate(host string) (*tls.Certificate, error) {
	now := time.Now()
	c.mu.Lock()
	if elem, ok := c.items[host]; ok {
		entry := elem.Value.(*cacheEntry)
		if now.Add(5 * time.Minute).Before(entry.expiresAt) {
			c.evictLL.MoveToFront(elem)
			cert := entry.cert
			c.mu.Unlock()
			return cert, nil
		}
		c.evictLL.Remove(elem)
		delete(c.items, host)
	}
	c.mu.Unlock()

	cert, err := GenerateLeaf(c.ca, c.caKey, host, c.ttl)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[host]; ok {
		c.evictLL.MoveToFront(elem)
		return elem.Value.(*cacheEntry).cert, nil
	}
	for c.evictLL.Len() >= c.maxSize {
		oldest := c.evictLL.Back()
		if oldest == nil {
			break
		}
		c.evictLL.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).host)
	}
	elem := c.evictLL.PushFront(&cacheEntry{
		host:      host,
		cert:      cert,
		expiresAt: cert.Leaf.NotAfter,
	})
	c.items[host] = elem
	return cert, nil
}

// CAPEM returns the PEM-encoded public certificate of the local CA.
func (c *CertCache) CAPEM() []byte {
	if c == nil || c.ca == nil {
		return nil
	}
	var b bytes.Buffer
	_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.ca.Raw})
	return b.Bytes()
}

// Len returns current number of cached certificates.
func (c *CertCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}
