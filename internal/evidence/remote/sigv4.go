// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// AWSConfig holds static SigV4 credentials for an object-storage sink. Secrets
// are never logged and are read only from a protected file.
type AWSConfig struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	Region          string `json:"region"`
	Service         string `json:"service,omitempty"`
}

const sigV4Algorithm = "AWS4-HMAC-SHA256"

// LoadAWSCredentials reads a strict JSON credentials file with 0600-style
// permissions and symlink rejection.
func LoadAWSCredentials(path string) (AWSConfig, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return AWSConfig{}, fmt.Errorf("evidence sink: aws credentials file is required")
	}
	raw, err := securefile.Read(clean, securefile.Options{
		MaxBytes:        16 * 1024,
		DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
		RejectSymlink:   true,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AWSConfig{}, fmt.Errorf("evidence sink: aws credentials file %q does not exist", clean)
		}
		return AWSConfig{}, fmt.Errorf("evidence sink: read aws credentials: %w", err)
	}
	var cfg AWSConfig
	if err := jsonscan.DecodeStrict(bytes.TrimSpace(raw), &cfg); err != nil {
		return AWSConfig{}, fmt.Errorf("evidence sink: invalid aws credentials file: %v", err)
	}
	if err := cfg.validate(); err != nil {
		return AWSConfig{}, err
	}
	return cfg, nil
}

func (c AWSConfig) validate() error {
	if strings.TrimSpace(c.AccessKeyID) == "" || strings.TrimSpace(c.SecretAccessKey) == "" {
		return fmt.Errorf("evidence sink: aws credentials require access_key_id and secret_access_key")
	}
	if strings.ContainsAny(c.AccessKeyID+c.SecretAccessKey+c.SessionToken, "\r\n") {
		return fmt.Errorf("evidence sink: aws credentials must not contain newlines")
	}
	if strings.TrimSpace(c.Region) == "" {
		return fmt.Errorf("evidence sink: aws credentials require region")
	}
	if c.Service == "" {
		c.Service = "s3"
	}
	return nil
}

// signV4 computes and attaches an AWS Signature Version 4 Authorization header.
func signV4(req *http.Request, payload []byte, cfg AWSConfig, now time.Time) error {
	service := cfg.Service
	if service == "" {
		service = "s3"
	}
	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	shortDate := amzDate[:8]

	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("x-amz-date", amzDate)
	if cfg.SessionToken != "" {
		req.Header.Set("x-amz-security-token", cfg.SessionToken)
	}

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := canonicalQueryString(req.URL.RawQuery)

	headerNames := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if cfg.SessionToken != "" {
		headerNames = append(headerNames, "x-amz-security-token")
	}
	sort.Strings(headerNames)

	var canonicalHeaders strings.Builder
	for _, name := range headerNames {
		var value string
		switch name {
		case "host":
			value = req.URL.Host
		default:
			value = req.Header.Get(name)
		}
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteString(":")
		canonicalHeaders.WriteString(strings.TrimSpace(value))
		canonicalHeaders.WriteString("\n")
	}
	signedHeaders := strings.Join(headerNames, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := shortDate + "/" + cfg.Region + "/" + service + "/aws4_request"
	requestSum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(requestSum[:]),
	}, "\n")

	signingKey := hmacSHA256([]byte("AWS4"+cfg.SecretAccessKey), shortDate)
	signingKey = hmacSHA256(signingKey, cfg.Region)
	signingKey = hmacSHA256(signingKey, service)
	signingKey = hmacSHA256(signingKey, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, cfg.AccessKeyID, scope, signedHeaders, signature,
	))
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	pairs := strings.Split(rawQuery, "&")
	sort.Slice(pairs, func(i, j int) bool { return pairs[i] < pairs[j] })
	return strings.Join(pairs, "&")
}
