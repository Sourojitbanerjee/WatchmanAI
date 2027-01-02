// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"io"
)

const (
	encodingGzip  = "gzip_archive"
	encodingZlib  = "zlib_stream"
	encodingBzip2 = "bzip2_archive"
	encodingZip   = "zip_archive"
	encodingTar   = "tar_archive"

	maxArchiveDepth        = 5
	maxArchiveEntries      = 64
	maxArchiveOutputBytes  = 8 * 1024 * 1024
	maxArchiveSingleMember = 2 * 1024 * 1024
)

// peelArchiveBytes inspects raw bytes for compressed or archived wrapper magic
// headers (gzip, zlib, bzip2, ZIP, tar) and safely extracts recoverable text
// under strict depth, entry-count, and output-byte zip-bomb budgets.
// Unsupported strong wrappers (zstd, xz, 7z, rar, lz4) or encrypted/truncated
// archives return complete=false so outbound scanning fails closed.
func peelArchiveBytes(raw []byte, depth int, budget *int) (views []decodedResult, complete bool) {
	if len(raw) < 4 || depth >= maxArchiveDepth || budget == nil || *budget <= 0 {
		return nil, depth < maxArchiveDepth
	}
	complete = true

	// Detect unsupported compression formats by exact magic signatures.
	if hasUnsupportedArchiveMagic(raw) {
		return nil, false
	}

	// 1. gzip (1f 8b) — reads concatenated members + Name/Comment/Extra metadata.
	if len(raw) >= 10 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08 {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false
		}
		defer func() { _ = zr.Close() }()
		zr.Multistream(true)
		var out bytes.Buffer
		if zr.Name != "" {
			out.WriteString(zr.Name)
			out.WriteByte('\n')
		}
		if zr.Comment != "" {
			out.WriteString(zr.Comment)
			out.WriteByte('\n')
		}
		if len(zr.Extra) > 0 {
			out.Write(zr.Extra)
			out.WriteByte('\n')
		}
		limit := min(*budget, maxArchiveSingleMember)
		n, rerr := io.Copy(&out, io.LimitReader(zr, int64(limit)+1))
		if int(n) > limit {
			complete = false
		}
		*budget -= int(min(n, int64(limit)))
		if rerr != nil {
			complete = false
		}
		if out.Len() > 0 {
			inner := out.Bytes()
			views = append(views, decodedResult{text: string(inner), encoding: encodingGzip})
			if sub, subOK := peelArchiveBytes(inner, depth+1, budget); !subOK {
				complete = false
			} else {
				views = append(views, sub...)
			}
		}
		return views, complete
	}

	// 2. bzip2 (BZh[1-9])
	if len(raw) >= 10 && raw[0] == 'B' && raw[1] == 'Z' && raw[2] == 'h' && raw[3] >= '1' && raw[3] <= '9' {
		br := bzip2.NewReader(bytes.NewReader(raw))
		limit := min(*budget, maxArchiveSingleMember)
		data, err := io.ReadAll(io.LimitReader(br, int64(limit)+1))
		if len(data) > limit {
			data = data[:limit]
			complete = false
		}
		if err != nil {
			complete = false
		}
		*budget -= len(data)
		if len(data) > 0 {
			views = append(views, decodedResult{text: string(data), encoding: encodingBzip2})
			if sub, subOK := peelArchiveBytes(data, depth+1, budget); !subOK {
				complete = false
			} else {
				views = append(views, sub...)
			}
		}
		return views, complete
	}

	// 3. ZIP (PK\x03\x04) — inspects names, comments, and member contents; rejects encrypted.
	if len(raw) >= 22 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04 {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, false
		}
		var out bytes.Buffer
		if zr.Comment != "" {
			out.WriteString(zr.Comment)
			out.WriteByte('\n')
		}
		for idx, f := range zr.File {
			if idx >= maxArchiveEntries {
				complete = false
				break
			}
			if f.Flags&0x1 != 0 {
				// Encrypted ZIP entry cannot be inspected.
				complete = false
				continue
			}
			out.WriteString(f.Name)
			out.WriteByte('\n')
			if f.Comment != "" {
				out.WriteString(f.Comment)
				out.WriteByte('\n')
			}
			rc, oerr := f.Open()
			if oerr != nil {
				complete = false
				continue
			}
			limit := min(*budget, maxArchiveSingleMember)
			data, rerr := io.ReadAll(io.LimitReader(rc, int64(limit)+1))
			_ = rc.Close()
			if len(data) > limit || rerr != nil {
				complete = false
				if len(data) > limit {
					data = data[:limit]
				}
			}
			*budget -= len(data)
			if len(data) > 0 {
				out.Write(data)
				out.WriteByte('\n')
				if sub, subOK := peelArchiveBytes(data, depth+1, budget); !subOK {
					complete = false
				} else {
					views = append(views, sub...)
				}
			}
		}
		if out.Len() > 0 {
			views = append(views, decodedResult{text: out.String(), encoding: encodingZip})
		}
		return views, complete
	}

	// 4. POSIX tar ("ustar" magic at offset 257).
	if len(raw) >= 512 && bytes.Equal(raw[257:262], []byte("ustar")) {
		tr := tar.NewReader(bytes.NewReader(raw))
		var out bytes.Buffer
		for idx := 0; idx < maxArchiveEntries; idx++ {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				complete = false
				break
			}
			out.WriteString(hdr.Name)
			out.WriteByte('\n')
			if hdr.Linkname != "" {
				out.WriteString(hdr.Linkname)
				out.WriteByte('\n')
			}
			for k, v := range hdr.PAXRecords {
				out.WriteString(k)
				out.WriteByte('=')
				out.WriteString(v)
				out.WriteByte('\n')
			}
			if hdr.Size > 0 {
				limit := min(*budget, maxArchiveSingleMember)
				data, rerr := io.ReadAll(io.LimitReader(tr, int64(limit)+1))
				if len(data) > limit || rerr != nil {
					complete = false
					if len(data) > limit {
						data = data[:limit]
					}
				}
				*budget -= len(data)
				if len(data) > 0 {
					out.Write(data)
					out.WriteByte('\n')
					if sub, subOK := peelArchiveBytes(data, depth+1, budget); !subOK {
						complete = false
					} else {
						views = append(views, sub...)
					}
				}
			}
		}
		if out.Len() > 0 {
			views = append(views, decodedResult{text: out.String(), encoding: encodingTar})
		}
		return views, complete
	}

	// 5. zlib (weak header check — only confirmed if Adler-32/stream succeeds).
	if len(raw) >= 6 && raw[0] == 0x78 && (raw[1] == 0x01 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda) {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer func() { _ = zr.Close() }()
			limit := min(*budget, maxArchiveSingleMember)
			data, rerr := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
			if rerr == nil && len(data) > 0 {
				if len(data) > limit {
					data = data[:limit]
					complete = false
				}
				*budget -= len(data)
				views = append(views, decodedResult{text: string(data), encoding: encodingZlib})
				if sub, subOK := peelArchiveBytes(data, depth+1, budget); !subOK {
					complete = false
				} else {
					views = append(views, sub...)
				}
			}
		}
	}

	return views, complete
}

func hasArchiveMagic(raw []byte) bool {
	if hasUnsupportedArchiveMagic(raw) {
		return true
	}
	if len(raw) >= 10 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08 {
		return true // gzip
	}
	if len(raw) >= 10 && raw[0] == 'B' && raw[1] == 'Z' && raw[2] == 'h' && raw[3] >= '1' && raw[3] <= '9' {
		return true // bzip2
	}
	if len(raw) >= 22 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04 {
		return true // zip
	}
	if len(raw) >= 512 && bytes.Equal(raw[257:262], []byte("ustar")) {
		return true // tar
	}
	if len(raw) >= 6 && raw[0] == 0x78 && (raw[1] == 0x01 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda) {
		return true // zlib
	}
	return false
}

func hasUnsupportedArchiveMagic(raw []byte) bool {
	if len(raw) >= 4 && bytes.Equal(raw[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		return true // zstd
	}
	if len(raw) >= 6 && bytes.Equal(raw[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
		return true // xz
	}
	if len(raw) >= 6 && bytes.Equal(raw[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}) {
		return true // 7z
	}
	if len(raw) >= 7 && bytes.Equal(raw[:7], []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00}) {
		return true // rar4
	}
	if len(raw) >= 8 && bytes.Equal(raw[:8], []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}) {
		return true // rar5
	}
	if len(raw) >= 4 && bytes.Equal(raw[:4], []byte{0x04, 0x22, 0x4d, 0x18}) {
		return true // lz4
	}
	return false
}
