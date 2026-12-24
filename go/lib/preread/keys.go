// SPDX-License-Identifier: Apache-2.0

package preread

import "sync"

// Only ReadKey can see unsealed key material. Even if another setting
// (such as a destination's credentials file) names the very same path,
// ordinary ReadFile and Open must never return the plaintext.
var keys = struct {
	sync.Mutex
	byPath map[string]*entry
}{byPath: make(map[string]*entry)}

// KeepKey takes ownership of material for the duration of a host command.
// The caller defers the returned cleanup before changing user. Keep a
// decryption error too, so no reader retries it as an ordinary file.
func KeepKey(path string, material []byte, err error) func() {
	keys.Lock()
	defer keys.Unlock()
	e := &entry{read: material, err: err}
	if keys.byPath[path] != nil {
		panic("key already kept")
	}
	keys.byPath[path] = e
	return func() {
		keys.Lock()
		defer keys.Unlock()
		clear(e.read)
		delete(keys.byPath, path)
	}
}

// ReadKey is ReadFile for server keys. The caller clears the copy.
func ReadKey(path string) ([]byte, error) {
	if raw, kept, err := KeptKey(path); kept {
		return raw, err
	}
	return ReadFile(path)
}

// KeptKey is the key kept under path, if any: for a reader with rules of
// its own about opening a file. The caller clears the copy.
func KeptKey(path string) (raw []byte, kept bool, err error) {
	keys.Lock()
	defer keys.Unlock()
	e := keys.byPath[path]
	if e == nil {
		return nil, false, nil
	}
	return append([]byte(nil), e.read...), true, e.err
}
