// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// The user-level credential store, credentials.json (never in a
// repository), and settings.json next to it (ADR-0058 Decision 1): the
// same files, schema and modes as the TypeScript CLI (internal
// docs/design/go-cli.md, decision 11). Each is
//
//	{"servers": {"<server>": {"token": ..., "issuedAt": ..., ...}}}
//	{"defaultServer": "<server>"}
//
// written as JSON.stringify(value, null, 2) and a newline, readable by its
// owner only (0600), replaced atomically, keeping every key and entry this
// version does not know. A file that is missing, unreadable or not JSON
// reads as empty, so the next write replaces it. One that another program
// holds on Windows is none of these: it is an error (readStoreFile).

// readJSONFile is JSON.parse(readFileSync(path, "utf8")) inside a try: the
// parsed value, and false when the file is missing, unreadable or not JSON.
func readJSONFile(path string) (any, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return parseJSONFile(data)
}

func parseJSONFile(data []byte) (any, bool) {
	text := jsval.DecodeUTF8(data)
	if strings.HasPrefix(text, "\uFEFF") {
		return nil, false // JSON.parse refuses a byte order mark; readFileSync keeps it
	}
	v, err := jsjson.Parse([]byte(text))
	if err != nil {
		return nil, false
	}
	return v, true
}

// readStoreFile is the parsed file, nil when it reads as empty. A file that
// another program still holds is an error instead: taken for an empty one,
// the user looks signed out, and the next write drops what it holds.
func readStoreFile(path string) (any, error) {
	data, err := readFile(path)
	if readHeld(err) {
		return nil, err
	}
	if err != nil {
		return nil, nil
	}
	v, _ := parseJSONFile(data)
	return v, nil
}

// existsSync is fs.existsSync: false on any error.
func existsSync(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// StoredServerKey is the form servers are stored under, in
// credentials.json and settings.json: the URL without trailing slashes.
func StoredServerKey(server string) string { return strings.TrimRight(server, "/") }

// readCredentialsFile is the parsed credentials.json, nil when there is
// none to read (also inside an agent-safe run, and for a file holding null).
func readCredentialsFile(env Env) (any, error) {
	blocked, err := operatorStoreBlocked(env)
	if err != nil || blocked {
		return nil, err
	}
	path, err := CredentialsPath(env)
	if err != nil {
		return nil, err
	}
	return readStoreFile(path)
}

// get is file?.servers?.[key] and the like: v[key] when v is not nullish.
func get(v any, key string) (any, bool) {
	if v == nil {
		return nil, false
	}
	return jsval.Get(v, key)
}

// Entry is one stored credential: the server as credentials.json keys it,
// and its entry as parsed (an object for any file a CLI wrote).
type Entry struct {
	Server     string
	Credential any
}

// ListCredentials is listCredentials(): Object.entries of the file's
// servers, as stored: a sealed entry has no token (LoadCredential opens it).
func ListCredentials(env Env) ([]Entry, error) {
	file, err := readCredentialsFile(env)
	if err != nil {
		return nil, err
	}
	servers, ok := get(file, "servers")
	if !ok || servers == nil {
		return nil, nil
	}
	return entries(servers), nil
}

// entries is Object.entries(v) for a JSON value that is not nullish.
func entries(v any) []Entry {
	var out []Entry
	switch x := v.(type) {
	case jsjson.Object:
		for _, m := range x {
			out = append(out, Entry{m.Key, m.Value})
		}
	case []any:
		for i, e := range x {
			out = append(out, Entry{strconv.Itoa(i), e})
		}
	case string:
		for i, u := range jsval.UTF16(x) {
			out = append(out, Entry{strconv.Itoa(i), jsval.FromUTF16([]uint16{u})})
		}
	}
	return out
}

// StoredServers is the servers with a stored credential.
func StoredServers(env Env) ([]string, error) {
	list, err := ListCredentials(env)
	if err != nil {
		return nil, err
	}
	servers := make([]string, len(list))
	for i, e := range list {
		servers[i] = e.Server
	}
	return servers, nil
}

// LoadCredential is loadCredential(server): the stored entry for server,
// nil when none (or a nullish one), its token opened when it is sealed. One
// that cannot be opened is a *ProtectionError. It does not read
// VARLATCH_TOKEN.
func LoadCredential(server string, env Env) (any, error) {
	return readTwice(func() (any, error) {
		entry, err := LoadEntry(server, env)
		if err != nil {
			return nil, err
		}
		return openEntry(server, entry, env)
	})
}

// LoadEntry is the entry as stored, for what a sealed one shows too: its
// name, id and times.
func LoadEntry(server string, env Env) (any, error) {
	file, err := readCredentialsFile(env)
	if err != nil {
		return nil, err
	}
	servers, _ := get(file, "servers")
	v, _ := get(servers, StoredServerKey(server))
	return v, nil
}

// SaveCredential is saveCredential(server, credential): the entry for
// server replaced, every other key and entry kept. The token is sealed when
// the directory is protected.
func SaveCredential(server string, credential jsjson.Object, env Env) error {
	file, err := readCredentialsFile(env)
	if err != nil {
		return err
	}
	if credential, err = entryToStore(server, credential, env); err != nil {
		return err
	}
	key := StoredServerKey(server)
	if file == nil {
		file = jsjson.Object{{Key: "servers", Value: jsjson.Object{}}}
	}
	switch f := file.(type) {
	case jsjson.Object:
		servers, ok := f.Get("servers")
		if !ok || servers == nil {
			servers = jsjson.Object{}
			f = f.Set("servers", servers)
		}
		switch s := servers.(type) {
		case jsjson.Object:
			f = f.Set("servers", s.Set(key, credential))
		case []any:
			// A property of an array: JSON.stringify writes its elements only.
			f = f.Set("servers", setIndex(s, key, credential))
		default:
			return &TypeError{Message: fmt.Sprintf("credentials.json: its servers are %s, not an object; the credential was not stored", describe(s))}
		}
		file = f
	case []any:
		// `parsed.servers ??= {}` gives the array a property; the file is
		// written as it was, and the credential is lost.
	default:
		return &TypeError{Message: fmt.Sprintf("credentials.json holds %s, not an object; the credential was not stored", describe(f))}
	}
	return writeCredentialsFile(file, env)
}

// setIndex is arr[key] = value: an element when key is an array index
// (holes as null), else a property JSON.stringify does not write.
func setIndex(arr []any, key string, value any) []any {
	n, err := strconv.ParseUint(key, 10, 32)
	if err != nil || strconv.FormatUint(n, 10) != key || n == 1<<32-1 {
		return arr
	}
	out := append([]any(nil), arr...)
	for uint64(len(out)) <= n {
		out = append(out, nil)
	}
	out[n] = value
	return out
}

// describe names a JSON value's type for a TypeError.
func describe(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "a boolean"
	case float64:
		return "a number"
	case string:
		return "a string"
	case []any:
		return "an array"
	}
	return "an object"
}

// DeleteCredential is deleteCredential(server): false when nothing truthy
// is stored for it; otherwise the entry is removed and, when it was the
// default server, the default is forgotten.
func DeleteCredential(server string, env Env) (bool, error) {
	file, err := readCredentialsFile(env)
	if err != nil {
		return false, err
	}
	key := StoredServerKey(server)
	servers, _ := get(file, "servers")
	entry, ok := get(servers, key)
	if !ok || !jsjson.Truthy(entry) {
		return false, nil
	}
	// Read before anything changes: were it to fail after the entry is gone,
	// deleting again would find nothing and never forget the default.
	def, err := DefaultServer(env)
	if err != nil {
		return false, err
	}
	f := file.(jsjson.Object) // only an object's servers can hold an entry
	switch s := servers.(type) {
	case jsjson.Object:
		kept := jsjson.Object{}
		for _, m := range s {
			if m.Key != key {
				kept = append(kept, m)
			}
		}
		f = f.Set("servers", kept)
	case []any:
		out := append([]any(nil), s...)
		i, _ := strconv.Atoi(key)
		out[i] = nil // delete leaves a hole; JSON.stringify writes null
		f = f.Set("servers", out)
	default:
		return false, &TypeError{Message: "credentials.json: its servers are a string; the credential was not removed"}
	}
	if err := writeCredentialsFile(f, env); err != nil {
		return false, err
	}
	if def != "" && def == key {
		if err := SetDefaultServer("", false, env); err != nil {
			return false, err
		}
	}
	return true, nil
}

func writeCredentialsFile(file any, env Env) error {
	blocked, err := operatorStoreBlocked(env)
	if err != nil {
		return err
	}
	if blocked {
		return &ContextError{Message: "This command runs inside agent-safe run " + AgentRunOf(env) + ", which never writes the operator's credential store."}
	}
	path, err := CredentialsPath(env)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return err
	}
	return writePrivateFile(path, string(jsjson.StringifyIndent(file, 2))+"\n")
}

// temporaryName is a new name for path's temporary file, in the same
// directory. removeLeftovers recognizes these names.
func temporaryName(path string) (string, error) {
	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"."+strconv.Itoa(os.Getpid())+"."+hex.EncodeToString(random)+".tmp"), nil
}

// writePrivateFile is packages/context's writePrivateFile: text written to
// a temporary file in the same directory, created 0600 and flushed, then
// renamed over path (retried on Windows while another program holds it
// open, ReplaceFile), and the directory synced. Readers see the old file or
// the new one, never a partial write, and the new file is never readable
// by anyone else.
func writePrivateFile(path, text string) error {
	temporary, err := temporaryName(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		_ = os.Remove(temporary)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(temporary)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Chmod(temporary, 0o600); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := ReplaceFile(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	// Durable (ADR-0074 Decision 5): the rename itself reaches the disk
	// before the write counts as done.
	return SyncDir(filepath.Dir(path))
}

// Settings (ADR-0058 Decision 1).

func readSettings(env Env) (jsjson.Object, error) {
	blocked, err := operatorStoreBlocked(env)
	if err != nil || blocked {
		return jsjson.Object{}, err
	}
	path, err := SettingsPath(env)
	if err != nil {
		return nil, err
	}
	v, err := readStoreFile(path)
	if err != nil {
		return nil, err
	}
	if o, ok := v.(jsjson.Object); ok {
		return o, nil
	}
	return jsjson.Object{}, nil
}

func writeSettings(settings jsjson.Object, env Env) error {
	blocked, err := operatorStoreBlocked(env)
	if err != nil {
		return err
	}
	if blocked {
		return &ContextError{Message: "This command runs inside agent-safe run " + AgentRunOf(env) + ", which never writes the operator's settings."}
	}
	path, err := SettingsPath(env)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return err
	}
	return writePrivateFile(path, string(jsjson.StringifyIndent(settings, 2))+"\n")
}

// DefaultServer is the remembered default server, "" when none.
func DefaultServer(env Env) (string, error) {
	settings, err := readSettings(env)
	if err != nil {
		return "", err
	}
	if v, ok := settings.Value("defaultServer").(string); ok {
		return v, nil
	}
	return "", nil
}

// SettingsLockPath is the lock every read-modify-write of settings.json
// in the Go CLI holds (ADR-0073 Decision 4): settings.json.lock next to it.
func SettingsLockPath(env Env) (string, error) { return configFile(env, "settings.json.lock") }

// lockSettings takes the exclusive lock on settings.json.lock (flock on
// Unix, LockFileEx on Windows), creating it owner-only, and gives the
// function that releases it. Reads take no lock; the write itself stays
// writePrivateFile's atomic rename.
func lockSettings(env Env) (func(), error) {
	blocked, err := operatorStoreBlocked(env)
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, &ContextError{Message: "This command runs inside agent-safe run " + AgentRunOf(env) + ", which never writes the operator's settings."}
	}
	path, err := SettingsLockPath(env)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// UpdateSettings is one locked read-modify-write of settings.json: change
// gets the settings as read under the lock and gives them back with write
// true to have them written, or false to leave the file as it is. Every
// key it does not change is kept.
func UpdateSettings(env Env, change func(settings jsjson.Object) (jsjson.Object, bool, error)) error {
	unlock, err := lockSettings(env)
	if err != nil {
		return err
	}
	defer unlock()
	settings, err := readSettings(env)
	if err != nil {
		return err
	}
	next, write, err := change(settings)
	if err != nil || !write {
		return err
	}
	return writeSettings(next, env)
}

// ReadSettings is settings.json as an object, empty when there is none to
// read (also inside an agent-safe run with the operator's store). It takes
// no lock.
func ReadSettings(env Env) (jsjson.Object, error) { return readSettings(env) }

// SetDefaultServer remembers server as the default (in its stored form);
// set false forgets the default. Other settings are kept.
func SetDefaultServer(server string, set bool, env Env) error {
	return UpdateSettings(env, func(settings jsjson.Object) (jsjson.Object, bool, error) {
		return withDefaultServer(settings, server, set), true, nil
	})
}

// withDefaultServer is settings with the default server set or forgotten.
func withDefaultServer(settings jsjson.Object, server string, set bool) jsjson.Object {
	if set {
		return settings.Set("defaultServer", StoredServerKey(server))
	}
	kept := jsjson.Object{}
	for _, m := range settings {
		if m.Key != "defaultServer" {
			kept = append(kept, m)
		}
	}
	return kept
}

// RememberServerIfUnset makes server the default after a sign-in stored
// its credential, only when none is set (ADR-0058 Decision 1); it never
// replaces one. It reports whether it set it. The check and the set are
// one locked read-modify-write (ADR-0073 Decision 4), so two sign-ins at
// once never both set it.
func RememberServerIfUnset(server string, env Env) (bool, error) {
	blocked, err := operatorStoreBlocked(env)
	if err != nil || blocked {
		return false, err
	}
	set := false
	err = UpdateSettings(env, func(settings jsjson.Object) (jsjson.Object, bool, error) {
		if v, ok := settings.Value("defaultServer").(string); ok && v != "" {
			return settings, false, nil
		}
		set = true
		return withDefaultServer(settings, server, true), true, nil
	})
	if err != nil {
		return false, err
	}
	return set, nil
}

// IsTypeError reports whether err is a *TypeError.
func IsTypeError(err error) bool {
	var t *TypeError
	return errors.As(err, &t)
}
