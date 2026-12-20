// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// EnvConfig overrides config path discovery when set.
const EnvConfig = "WATCHMAN_CONFIG"

var defaultSystemConfigPath = "/etc/watchman/watchman.yaml"

// LoadConfigOrDefault loads path when non-empty or returns built-in defaults.
func LoadConfigOrDefault(path string) (*config.Config, error) {
	if path != "" {
		cfg, err := config.Load(path)
		if err != nil {
			return nil, fmt.Errorf("loading config %q: %w", path, err)
		}
		return cfg, nil
	}
	return config.Defaults(), nil
}

// ConfigPathIsSecure verifies that path is a regular file not writable by
// group or other and owned by root, the invoking user, or the dedicated
// watchman-proxy service user.
func ConfigPathIsSecure(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("lstat config %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("config %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config %q is not a regular file", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("config %q is writable by group or other", path)
	}
	ownerUID, ok := configPathOwnerUID(info)
	if !ok {
		return nil
	}
	euid := currentEUID()
	if ownerUID != 0 && ownerUID != euid && !configPathOwnerTrusted(ownerUID) {
		return fmt.Errorf("config %q is owned by uid %d, not root or invoking user", path, ownerUID)
	}
	return nil
}

// DiscoverConfigPath returns the first secure config file path found across
// WATCHMAN_CONFIG, $XDG_CONFIG_HOME/watchman/watchman.yaml,
// ~/.config/watchman/watchman.yaml, and /etc/watchman/watchman.yaml.
func DiscoverConfigPath() string {
	return discoverConfigPath(defaultSystemConfigPath)
}

// DiscoverConfigPathStrict behaves like DiscoverConfigPath except that an
// existing candidate that is non-regular, unreadable, or insecure fails closed.
func DiscoverConfigPathStrict() (string, error) {
	return discoverConfigPathStrict(defaultSystemConfigPath)
}

func configPathCandidates(systemPath string) []string {
	var candidates []string
	if env := os.Getenv(EnvConfig); env != "" {
		candidates = append(candidates, env)
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "watchman", "watchman.yaml"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".config", "watchman", "watchman.yaml"))
	}
	if systemPath != "" {
		candidates = append(candidates, systemPath)
	}
	return candidates
}

func discoverConfigPath(systemPath string) string {
	for _, c := range configPathCandidates(systemPath) {
		clean, err := filepath.Abs(filepath.Clean(c))
		if err != nil {
			continue
		}
		info, err := os.Lstat(clean)
		if err == nil && info.Mode().IsRegular() && ConfigPathIsSecure(clean) == nil {
			return clean
		}
	}
	return ""
}

func discoverConfigPathStrict(systemPath string) (string, error) {
	for _, c := range configPathCandidates(systemPath) {
		clean, err := filepath.Abs(filepath.Clean(c))
		if err != nil {
			return "", fmt.Errorf("resolving config path %q: %w", c, err)
		}
		info, err := os.Lstat(clean)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", fmt.Errorf("lstat config %q: %w", clean, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("config %q must not be a symlink", clean)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("config %q is not a regular file", clean)
		}
		if err := ConfigPathIsSecure(clean); err != nil {
			return "", err
		}
		return clean, nil
	}
	return "", nil
}
