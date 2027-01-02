// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPeelNestedGzipZipTarAndUnsupportedMagic(t *testing.T) {
	t.Parallel()
	secret := "AKIA" + "IOSFODNN7EXAMPLE"

	// 1. base64(gzip(secret))
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	gw.Name = "leak.txt"
	_, _ = gw.Write([]byte("key=" + secret))
	_ = gw.Close()
	b64Gzip := base64.StdEncoding.EncodeToString(gzBuf.Bytes())

	cfg := config.Defaults()
	sc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if res := sc.ScanTextForDLP(context.Background(), b64Gzip); res.Clean {
		t.Fatalf("expected DLP to catch base64(gzip(secret))")
	}

	// 2. hex(zip(secret))
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	f, _ := zw.Create("creds.env")
	_, _ = f.Write([]byte("AWS_ACCESS_KEY_ID=" + secret))
	_ = zw.Close()
	hexZip := hex.EncodeToString(zipBuf.Bytes())
	if res := sc.ScanTextForDLP(context.Background(), hexZip); res.Clean {
		t.Fatalf("expected DLP to catch hex(zip(secret))")
	}

	// 3. base64(tar(secret))
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("token=" + secret)
	_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	b64Tar := base64.StdEncoding.EncodeToString(tarBuf.Bytes())
	if res := sc.ScanTextForDLP(context.Background(), b64Tar); res.Clean {
		t.Fatalf("expected DLP to catch base64(tar(secret))")
	}

	// 4. zlib round-trip
	var zBuf bytes.Buffer
	zlw := zlib.NewWriter(&zBuf)
	_, _ = zlw.Write([]byte(secret))
	_ = zlw.Close()
	budget := maxArchiveOutputBytes
	views, ok := peelArchiveBytes(zBuf.Bytes(), 0, &budget)
	if !ok || len(views) == 0 || !bytes.Contains([]byte(views[0].text), []byte(secret)) {
		t.Fatalf("expected zlib peel to recover secret, ok=%v len=%d", ok, len(views))
	}

	// 5. Unsupported strong magic (zstd) MUST report incomplete (fail closed).
	budget = maxArchiveOutputBytes
	_, ok = peelArchiveBytes([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01}, 0, &budget)
	if ok {
		t.Fatalf("expected zstd magic to report incomplete")
	}
}
