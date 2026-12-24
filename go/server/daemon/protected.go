// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/server/config"
)

// A host command has no unit credentials. Unseal while still root, before
// becoming the data directory owner. Preserve individual errors for the
// reader: a missing next key is normal, and an unavailable backup key
// must not strand the Root KEK. Doctor and escrow recovery must work even
// after a TPM reset.
func prepareProtected(cfg *config.Config, sub string, rest []string) (func(), error) {
	if fileOnly(append([]string{sub}, rest...)) {
		return nil, nil
	}
	paths := []string{cfg.RootKEKFile, cfg.NextRootKEKFile()}
	switch sub {
	case "doctor", "status", "config", "bootstrap-status", "release-check", "upgrade-request", "changes":
		return nil, nil
	case "kek":
		switch rest[0] {
		case "restore", "combine":
			return nil, nil
		case "verify", "split", "export":
			a, msg := parseKekArgs(rest[1:])
			if path := a.values["--file"]; msg != "" || path != "" && path != cfg.RootKEKFile {
				return nil, nil
			}
			paths = paths[:1]
		case "promote", "rotate":
			if rest[0] != "rotate" || rest[1] != "status" {
				return nil, errors.New("this version cannot change encrypted Root KEK files")
			}
		}
	case "backup":
		paths = append(paths, cfg.BackupKeyFile)
	}
	if err := guardSecretsHook(); err != nil {
		return nil, fmt.Errorf("cannot keep keys out of core dumps: %w", err)
	}
	dir, err := openKeyDir(filepath.Dir(cfg.RootKEKFile), nil)
	if err != nil {
		return nil, err
	}
	defer dir.close()
	var forget []func()
	for _, path := range paths {
		material, err := readProtected(dir, filepath.Base(path))
		if sub == "schema" && rest[0] == "upgrade" && path == cfg.RootKEKFile && err != nil {
			return nil, err
		}
		forget = append(forget, preread.KeepKey(path, material, err))
	}
	return func() {
		for _, clearKey := range forget {
			clearKey()
		}
	}, nil
}

func readProtected(dir *keyDir, name string) ([]byte, error) {
	f, err := dir.read(name)
	if err != nil {
		return nil, err
	}
	if !f.present {
		return nil, &os.PathError{Op: "open", Path: dir.full(name), Err: os.ErrNotExist}
	}
	defer f.clear()
	if f.uid != 0 || f.mode != 0o600 {
		return nil, fmt.Errorf("%s must be owned by root with mode 0600", dir.full(name))
	}
	raw, err := keyprotect.Decrypt(context.Background(), strings.TrimSuffix(name, ".cred"), f.raw)
	if err != nil {
		// A missing systemd-creds binary is not a missing key.
		return nil, fmt.Errorf("cannot open %s: %v (check systemd credentials and your off-host escrow)", dir.full(name), err)
	}
	return raw, nil
}
