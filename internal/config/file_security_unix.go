// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"sync"
	"syscall"
)

var trustedConfigOwnerCache sync.Map // map[int]bool

func validateConfigFileTrust(path string, info os.FileInfo) error {
	if info == nil {
		return fmt.Errorf("config %q has no file information", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("config %q is writable by group or other (mode %04o)", path, info.Mode().Perm())
	}
	uid, ok := configFileOwnerUID(info)
	if !ok {
		return nil
	}
	if uid != 0 && uid != os.Geteuid() && !configFileOwnerTrusted(uid) {
		return fmt.Errorf("config %q is owned by untrusted uid %d", path, uid)
	}
	return nil
}

func configFileOwnerUID(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

func configFileOwnerTrusted(uid int) bool {
	if cached, ok := trustedConfigOwnerCache.Load(uid); ok {
		return cached.(bool)
	}
	trusted := false
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		trusted = u.Username == "watchman-proxy"
	}
	trustedConfigOwnerCache.Store(uid, trusted)
	return trusted
}
