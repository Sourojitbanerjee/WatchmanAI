// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	defaultVersion       = "0.0.0-dev.unknown"
	sourceRevisionLength = 12
)

// Build metadata injected at link time via -ldflags.
var (
	Version   = defaultVersion
	BuildDate = "unknown"
	GitCommit = "unknown"
	GoVersion = "unknown"

	readBuildInfo = debug.ReadBuildInfo
)

func init() {
	resolveVersionFromBuildInfo()
}

func resolveVersionFromBuildInfo() {
	if Version != defaultVersion {
		return
	}
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" && !hasVCSBuildSettings(info.Settings) {
		Version = strings.TrimPrefix(info.Main.Version, "v")
		return
	}
	Version = sourceVersionFromBuildSettings(info.Settings)
}

func hasVCSBuildSettings(settings []debug.BuildSetting) bool {
	for _, s := range settings {
		if s.Key == "vcs" || strings.HasPrefix(s.Key, "vcs.") {
			return true
		}
	}
	return false
}

func sourceVersionFromBuildSettings(settings []debug.BuildSetting) string {
	revision := ""
	commitDate := ""
	dirty := true
	revisionSeen := false
	commitTimeSeen := false
	modifiedSeen := false

	for _, setting := range settings {
		switch setting.Key {
		case "vcs.revision":
			if revisionSeen {
				revision = ""
				continue
			}
			revisionSeen = true
			if isLowerHex(setting.Value) {
				revision = setting.Value
				if len(revision) > sourceRevisionLength {
					revision = revision[:sourceRevisionLength]
				}
			}
		case "vcs.time":
			if commitTimeSeen {
				commitDate = ""
				continue
			}
			commitTimeSeen = true
			if t, err := time.Parse(time.RFC3339, setting.Value); err == nil {
				commitDate = t.UTC().Format("20060102")
			}
		case "vcs.modified":
			if modifiedSeen {
				dirty = true
				continue
			}
			modifiedSeen = true
			modified, err := strconv.ParseBool(setting.Value)
			dirty = err != nil || modified
		}
	}

	if revision == "" {
		if modifiedSeen && dirty {
			return defaultVersion + ".dirty"
		}
		return defaultVersion
	}
	if commitDate == "" {
		commitDate = "unknown-date"
	}
	version := fmt.Sprintf("0.0.0-dev.%s.g%s", commitDate, revision)
	if dirty {
		version += ".dirty"
	}
	return version
}

func isLowerHex(s string) bool {
	if len(s) < sourceRevisionLength {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// HasExactBuildIdentity reports whether the binary carries non-default version
// and commit metadata.
func HasExactBuildIdentity() bool {
	version := strings.TrimSpace(Version)
	revision := strings.TrimSpace(GitCommit)
	return version != "" &&
		version != "unknown" &&
		version != defaultVersion &&
		!strings.HasPrefix(version, defaultVersion+".") &&
		revision != "" &&
		revision != "unknown"
}

// DisplayVersion formats Version for user-facing banners.
func DisplayVersion() string {
	if Version == "" {
		return "dev"
	}
	return "v" + strings.TrimPrefix(Version, "v")
}
