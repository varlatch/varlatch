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
	keys.Lock()
	e := keys.byPath[path]
	if e == nil {
		keys.Unlock()
		return ReadFile(path)
	}
	defer keys.Unlock()
	return append([]byte(nil), e.read...), e.err
}
