// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
)

// The files of ADR-0074 in the configuration directory, under
// remote-renewal/: per server, <file key>.staged (a staged enrollment's
// key), <file key>.key (a confirmed key, with its chain id) and
// <file key>.json (the journal). <file key> is the first 32 hex digits of
// the SHA-256 of the server's ServerKey, which is a URL and not a safe file
// name. The directory is 0700 and every file 0600 on Unix; on Windows both
// get an owner-only ACL. They are never read or written inside an
// agent-safe run (clientctx.RefuseInAgentRun), and only with the CLI lock
// held for a write.

// dirName is the directory's name in the configuration directory.
const dirName = clientctx.RemoteRenewalDir

// FileKey is a server's file key.
func FileKey(server string) (string, error) {
	key, err := clientctx.ServerKey(server)
	if err != nil {
		// A stored server no URL parser reads (an older CLI's entry):
		// its stored form names it.
		key = clientctx.StoredServerKey(server)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:32], nil
}

// Dir is the remote renewal directory.
func Dir(env clientctx.Env) (string, error) {
	dir, err := clientctx.ConfigDir(env)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, dirName), nil
}

// path is server's file with the extension.
func path(env clientctx.Env, server, ext string) (string, error) {
	if err := clientctx.RefuseInAgentRun(env); err != nil {
		return "", err
	}
	dir, err := Dir(env)
	if err != nil {
		return "", err
	}
	key, err := FileKey(server)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, key+ext), nil
}

// ensureDir makes the directory, owner-only.
func ensureDir(env clientctx.Env) (string, error) {
	dir, err := Dir(env)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	if err := ownerOnly(dir, true); err != nil {
		return "", err
	}
	return dir, nil
}

// readJSON reads a file into v; false when it does not exist.
func readJSON(p string, v any) (bool, error) {
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, errors.New(filepath.Base(p) + " in the remote renewal directory does not parse: " + err.Error())
	}
	return true, nil
}

// writeJSON writes v durably, owner-only.
func writeJSON(env clientctx.Env, p string, v any) error {
	if _, err := ensureDir(env); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := clientctx.WritePrivateFile(p, string(data)+"\n"); err != nil {
		return err
	}
	return ownerOnly(p, false)
}

// remove deletes a file durably; a missing one is fine.
func remove(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return clientctx.SyncDir(filepath.Dir(p))
}

// Servers lists the servers that have a journal or a key file, as the
// files name them: what `session cleanup` goes through.
func Servers(env clientctx.Env) ([]string, error) {
	if err := clientctx.RefuseInAgentRun(env); err != nil {
		return nil, err
	}
	dir, err := Dir(env)
	if err != nil {
		return nil, err
	}
	list, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range list {
		name := e.Name()
		var server string
		switch {
		case strings.HasSuffix(name, ".json"):
			var j Journal
			if ok, err := readJSON(filepath.Join(dir, name), &j); err != nil || !ok {
				continue
			}
			server = j.Server
		case strings.HasSuffix(name, ".key"), strings.HasSuffix(name, ".staged"):
			var k Key
			if ok, err := readJSON(filepath.Join(dir, name), &k); err != nil || !ok {
				continue
			}
			server = k.Server
		}
		if server != "" && !seen[server] {
			seen[server] = true
			out = append(out, server)
		}
	}
	return out, nil
}
