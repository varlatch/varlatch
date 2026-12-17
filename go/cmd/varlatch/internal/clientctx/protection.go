// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Credential protection: the secrets of the configuration directory sealed
// with a key only this machine can use (package credseal). While
// credential-protection.json exists, every write seals:
//
//   - an entry of credentials.json holds sealedToken in place of token, and
//     stays readable otherwise;
//   - pending-sign-ins.json and the remote renewal files are sealed whole,
//     under their own names.
//
// Every read accepts both forms at any time. A value that cannot be opened
// is a *ProtectionError, never "no token": remote renewal reads a missing
// token as a replaced session and ends its chain. Nothing is written in
// plain, or deleted, because the key cannot be used.

// sealedTokenField holds an entry's sealed token.
const sealedTokenField = "sealedToken"

// ProtectionError: a stored secret cannot be opened, or not be sealed.
type ProtectionError struct {
	// Never: this machine cannot open it, now or later; else trying again
	// may help.
	Never bool
	// LogIn: the key is there, and the machine's key store does not use it
	// now, as before the first login after a restart.
	LogIn bool
	Err   error
}

func (e *ProtectionError) Unwrap() error { return e.Err }

func (e *ProtectionError) Error() string {
	if e.Never {
		again := ""
		if credseal.Machine != nil {
			again = "To start over on a Mac with a Secure Enclave, run varlatch session protection reset and sign in again. "
		}
		return "varlatch: the stored sign-ins are protected and cannot be opened on this machine (" + e.Err.Error() + "). " + again +
			"To leave them as they are, set VARLATCH_CONFIG_DIR to another directory."
	}
	message := "varlatch: the stored sign-ins are protected, and their key cannot be used now (" + e.Err.Error() + ")."
	if e.LogIn {
		message += " Log in at this Mac, then run the command again."
	}
	return message
}

func protectionError(err error) error {
	if err == nil {
		return nil
	}
	return &ProtectionError{Never: errors.Is(err, credseal.ErrRejected), Err: err}
}

// isNever is whether err says that a value can never be opened here.
func isNever(err error) bool {
	var p *ProtectionError
	return errors.As(err, &p) && p.Never
}

var errKeyMissing = errors.New("credential-protection.json, which holds their key, is missing")

// ProtectionPath is credential-protection.json, the directory's key file.
func ProtectionPath(env Env) (string, error) { return configFile(env, "credential-protection.json") }

// readKey is the directory's key, nil when there is no key file. A file
// that cannot be read is an error, never "no protection"; a directory that
// is not one, or may not be searched, says nothing about a key, and keeps
// its own error for whoever reads or writes in it.
func readKey(env Env) (*credseal.Key, error) {
	path, err := ProtectionPath(env)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		if _, lerr := os.Lstat(path); errors.Is(lerr, os.ErrPermission) || errors.Is(lerr, syscall.ENOTDIR) {
			return nil, nil
		}
		return nil, protectionError(err)
	}
	key, err := credseal.ParseKey(data)
	return key, protectionError(err)
}

// opened is the last key this process opened: the machine's key store is
// asked once, not for every value.
var opened struct {
	sync.Mutex
	machine credseal.Protector
	id      string
	box     *credseal.Box
}

func openKey(key *credseal.Key) (*credseal.Box, error) {
	opened.Lock()
	defer opened.Unlock()
	if opened.box != nil && opened.id == key.ID && opened.machine == credseal.Machine {
		return opened.box, nil
	}
	box, err := key.Open()
	if err != nil {
		never := errors.Is(err, credseal.ErrRejected)
		return nil, &ProtectionError{Never: never, LogIn: !never, Err: err}
	}
	opened.machine, opened.id, opened.box = credseal.Machine, key.ID, box
	return box, nil
}

// openSealed opens a sealed value of the directory.
func openSealed(env Env, what, sealed string) ([]byte, error) {
	key, err := readKey(env)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, &ProtectionError{Never: true, Err: errKeyMissing}
	}
	box, err := openKey(key)
	if err != nil {
		return nil, err
	}
	plain, err := box.Open(what, sealed)
	return plain, protectionError(err)
}

// writeBox seals what is written now, nil when there is no protection and
// it is written in plain. A lost key file does not end protection: as long
// as something sealed is left, nothing is written in plain next to it.
func writeBox(env Env) (*credseal.Box, error) {
	key, err := readKey(env)
	if err != nil {
		return nil, err
	}
	if key != nil {
		return openKey(key)
	}
	if sealed, err := holdsSealed(env); err != nil || !sealed {
		return nil, err
	}
	return nil, &ProtectionError{Never: true, Err: errKeyMissing}
}

// holdsSealed is whether anything in the directory is sealed. What cannot
// be read is passed over: without protection, that is no reason to refuse
// a sign-in.
func holdsSealed(env Env) (bool, error) {
	file, err := readCredentialsFile(env)
	if err != nil {
		return false, err
	}
	if servers, _ := get(file, "servers"); servers != nil {
		for _, e := range entries(servers) {
			if _, sealed := sealedToken(e.Credential); sealed {
				return true, nil
			}
		}
	}
	dir, err := ConfigDir(env)
	if err != nil {
		return false, err
	}
	files, _ := secretFiles(dir)
	for _, path := range files {
		if data, err := os.ReadFile(path); err == nil && credseal.Sealed(string(data)) {
			return true, nil
		}
	}
	return false, nil
}

// Once more: a reader takes no lock, so a command that turns protection on
// or off may move a file between a reader's two reads. A value that does
// not open is read again once before that is the answer.
func readTwice[T any](read func() (T, error)) (T, error) {
	v, err := read()
	if isNever(err) {
		return read()
	}
	return v, err
}

// Entries of credentials.json.

func credentialName(server string) string { return "credential " + StoredServerKey(server) }

// sealedToken is an entry's sealed token, and whether it has one. A token
// in plain next to it counts instead: only an older CLI leaves one.
func sealedToken(entry any) (string, bool) {
	o, ok := entry.(jsjson.Object)
	if !ok || EntryToken(entry) != "" {
		return "", false
	}
	v, ok := o.Get(sealedTokenField)
	s, _ := v.(string)
	return s, ok
}

// renamed is o with the field from, replaced in place by to with value.
func renamed(o jsjson.Object, from, to, value string) jsjson.Object {
	out := make(jsjson.Object, 0, len(o))
	for _, m := range o {
		switch m.Key {
		case from:
			out = append(out, jsjson.Member{Key: to, Value: value})
		case to:
		default:
			out = append(out, m)
		}
	}
	return out
}

// openEntry is server's entry with its token, opened when it is sealed.
func openEntry(server string, entry any, env Env) (any, error) {
	sealed, ok := sealedToken(entry)
	if !ok {
		return entry, nil
	}
	token, err := openSealed(env, credentialName(server), sealed)
	if err != nil {
		return nil, err
	}
	return renamed(entry.(jsjson.Object), sealedTokenField, "token", string(token)), nil
}

// OpenEntry is a listed entry's credential with its token, opened when it
// is sealed.
func OpenEntry(e Entry, env Env) (any, error) { return openEntry(e.Server, e.Credential, env) }

// sealEntry is server's entry with its token sealed; one without a token
// in plain is given as it is.
func sealEntry(box *credseal.Box, server string, entry jsjson.Object) (jsjson.Object, error) {
	token, ok := entry.Value("token").(string)
	if !ok {
		return entry, nil
	}
	sealed, err := box.Seal(credentialName(server), []byte(token))
	if err != nil {
		return nil, err
	}
	return renamed(entry, "token", sealedTokenField, sealed), nil
}

// entryToStore is the entry SaveCredential writes for server.
// Before it seals one, the server's remote renewal files are sealed: an
// older CLI that met a sealed entry next to a journal it can read would
// take the session for replaced, and end its chain.
func entryToStore(server string, entry jsjson.Object, env Env) (jsjson.Object, error) {
	box, err := writeBox(env)
	if err != nil {
		return nil, err
	}
	if box == nil {
		return entry, nil
	}
	dir, err := ConfigDir(env)
	if err != nil {
		return nil, err
	}
	for _, name := range renewalFilesOf(server) {
		if err := sealFile(box, filepath.Join(dir, RemoteRenewalDir, name)); err != nil {
			return nil, err
		}
	}
	return sealEntry(box, server, entry)
}

// Files sealed whole.

// secretFile is the name of a remote renewal file: its server's key and
// what it holds.
var secretFile = regexp.MustCompile(`^([0-9a-f]{32})\.(json|key|staged)$`)

// fileName says what a whole file is. A staged machine key and the
// confirmed one are the same thing: confirming renames the file.
func fileName(path string) string {
	m := secretFile.FindStringSubmatch(filepath.Base(path))
	switch {
	case m == nil:
		return "pending sign-ins"
	case m[2] == "json":
		return "renewal journal " + m[1]
	}
	return "machine key " + m[1]
}

// ReadSecretFile reads a file that may be sealed whole.
func ReadSecretFile(env Env, path string) ([]byte, error) {
	return readTwice(func() ([]byte, error) {
		data, err := os.ReadFile(path)
		if err != nil || !credseal.Sealed(string(data)) {
			return data, err
		}
		return openSealed(env, fileName(path), string(data))
	})
}

// WriteSecretFile writes text to path atomically and durably, readable by
// its owner only (writePrivateFile), and sealed when the directory is
// protected. The CLI lock must be held.
func WriteSecretFile(env Env, path, text string) error {
	box, err := writeBox(env)
	if err != nil {
		return err
	}
	if box != nil {
		return writeSealed(box, path, []byte(text))
	}
	return writePrivateFile(path, text)
}

func writeSealed(box *credseal.Box, path string, plain []byte) error {
	sealed, err := box.Seal(fileName(path), plain)
	if err != nil {
		return err
	}
	return writePrivateFile(path, sealed+"\n")
}

// sealFile seals a file that is in plain; a missing one is fine.
func sealFile(box *credseal.Box, path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && credseal.Sealed(string(data)) {
		return nil
	}
	if err != nil {
		return err
	}
	return writeSealed(box, path, data)
}

// renewalFilesOf are the names server's remote renewal files can have, the
// journal first.
func renewalFilesOf(server string) []string {
	key := RenewalFileKey(server)
	return []string{key + ".json", key + ".key", key + ".staged"}
}

// secretFiles are the files of the directory that are sealed whole, as
// they exist now: the journals, then the machine keys, then the pending
// sign-ins. With an error, the ones that could be listed.
func secretFiles(dir string) ([]string, error) {
	list, err := os.ReadDir(filepath.Join(dir, RemoteRenewalDir))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	var journals, keys []string
	for _, e := range list {
		m := secretFile.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, RemoteRenewalDir, e.Name())
		if m[2] == "json" {
			journals = append(journals, path)
		} else {
			keys = append(keys, path)
		}
	}
	files := append(journals, keys...)
	if pending := filepath.Join(dir, "pending-sign-ins.json"); existsSync(pending) {
		files = append(files, pending)
	}
	return files, err
}

// plainCopies are the temporary copies in plain that a dead process left
// (leftovers.go) and that are not old enough to be removed.
func plainCopies(dir string) bool {
	for _, d := range []struct {
		path string
		name *regexp.Regexp
	}{{dir, credentialLeftover}, {filepath.Join(dir, RemoteRenewalDir), renewalLeftover}} {
		list, _ := os.ReadDir(d.path)
		for _, e := range list {
			if !d.name.MatchString(e.Name()) {
				continue
			}
			data, err := os.ReadFile(filepath.Join(d.path, e.Name()))
			if err == nil && !credseal.Sealed(string(data)) && !strings.Contains(string(data), `"`+sealedTokenField+`"`) {
				return true
			}
		}
	}
	return false
}
