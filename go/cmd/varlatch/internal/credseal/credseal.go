// SPDX-License-Identifier: Apache-2.0

// Package credseal seals the CLI's stored secrets with a key that only
// this machine can use, so a copy of the configuration directory is useless
// on another one. It does not protect from programs running as the same
// user: they can ask the same key, or run the CLI.
//
// A random data key per configuration directory seals every value with
// AES-256-GCM. A machine key, held by a Protector (the Secure Enclave on a
// Mac), wraps only that data key. The wrapped data key is kept in a small
// file (Key), which holds nothing usable elsewhere.
package credseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Protector is a machine's key store.
type Protector interface {
	// Kind names it in a key file.
	Kind() string
	// Wrap makes a new machine key and encrypts dataKey to it. blob is
	// what finds the machine key again; only this machine can use it.
	Wrap(dataKey []byte) (blob, wrapped []byte, err error)
	// Unwrap gives the data key back. The error is ErrRejected when the
	// machine's key store does not accept the blob or what it wrapped, so
	// trying again cannot help.
	Unwrap(blob, wrapped []byte) ([]byte, error)
}

// Machine is this machine's protector, nil where there is none (a variable
// for tests).
var Machine = machine()

var (
	// ErrUnsupported: the CLI knows no key store on this system. A Mac
	// without a Secure Enclave answers with an error of its own.
	ErrUnsupported = errors.New("this machine has no Secure Enclave the CLI can use")
	// ErrRejected: the value cannot be opened here, now or later.
	ErrRejected = errors.New("it was sealed on another machine, or is damaged")
)

const (
	keyVersion  = 1
	dataKeySize = 32
	// sealedPrefix starts every sealed value. It is not JSON, so a CLI
	// that does not know sealed files refuses one instead of reading it.
	sealedPrefix = "vlsealed1."
)

var b64 = base64.RawURLEncoding

// Key is a configuration directory's key, as its file holds it.
type Key struct {
	// ID is random: values are bound to it.
	ID string

	kind          string
	blob, wrapped []byte
}

type keyFile struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Key     string `json:"key"`
	Wrapped string `json:"wrapped"`
}

// NewKey makes a key on this machine and proves it: the data key is
// unwrapped again, through the blob alone, before the key is given.
func NewKey() (*Key, *Box, error) {
	if Machine == nil {
		return nil, nil, ErrUnsupported
	}
	random := make([]byte, dataKeySize+16)
	if _, err := rand.Read(random); err != nil {
		return nil, nil, err
	}
	dataKey := random[:dataKeySize]
	k := &Key{ID: b64.EncodeToString(random[dataKeySize:]), kind: Machine.Kind()}
	var err error
	if k.blob, k.wrapped, err = Machine.Wrap(dataKey); err != nil {
		return nil, nil, fmt.Errorf("no key could be made: %v", err) // not ErrRejected: nothing was sealed yet
	}
	got, err := Machine.Unwrap(k.blob, k.wrapped)
	if err != nil {
		return nil, nil, fmt.Errorf("the new key does not open what it sealed: %v", err)
	}
	if !bytes.Equal(got, dataKey) {
		return nil, nil, errors.New("the new key does not open what it sealed")
	}
	box, err := newBox(k.ID, dataKey)
	return k, box, err
}

// ParseKey reads a key file. A damaged one is ErrRejected, and one of a
// newer version says so: neither ever means there is no protection.
func ParseKey(data []byte) (*Key, error) {
	var f keyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w: the key file does not parse", ErrRejected)
	}
	if f.Version > keyVersion {
		return nil, fmt.Errorf("the key file has version %d, which this CLI does not know; upgrade the CLI", f.Version)
	}
	blob, err1 := b64.DecodeString(f.Key)
	wrapped, err2 := b64.DecodeString(f.Wrapped)
	if f.Version != keyVersion || err1 != nil || err2 != nil || f.ID == "" || f.Kind == "" || len(blob) == 0 || len(wrapped) == 0 {
		return nil, fmt.Errorf("%w: the key file is incomplete", ErrRejected)
	}
	return &Key{ID: f.ID, kind: f.Kind, blob: blob, wrapped: wrapped}, nil
}

// Kind names the key store that holds the machine key.
func (k *Key) Kind() string { return k.kind }

// Encode is the key file's text.
func (k *Key) Encode() string {
	data, _ := json.MarshalIndent(keyFile{
		Version: keyVersion, ID: k.ID, Kind: k.kind, Key: b64.EncodeToString(k.blob), Wrapped: b64.EncodeToString(k.wrapped),
	}, "", "  ")
	return string(data) + "\n"
}

// Open asks the machine's key store for the data key.
func (k *Key) Open() (*Box, error) {
	if Machine == nil || Machine.Kind() != k.kind {
		return nil, ErrRejected
	}
	dataKey, err := Machine.Unwrap(k.blob, k.wrapped)
	if err != nil {
		return nil, err
	}
	if len(dataKey) != dataKeySize {
		return nil, ErrRejected
	}
	return newBox(k.ID, dataKey)
}

// Box seals and opens values with a directory's data key.
type Box struct {
	id   string
	aead cipher.AEAD
}

func newBox(id string, dataKey []byte) (*Box, error) {
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{id: id, aead: aead}, nil
}

// Sealed is whether text is a sealed value.
func Sealed(text string) bool { return strings.HasPrefix(text, sealedPrefix) }

// Seal seals plain. what says what the value is, such as one server's
// credential: it opens only as the same thing.
func (b *Box) Seal(what string, plain []byte) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return sealedPrefix + b64.EncodeToString(b.aead.Seal(nonce, nonce, plain, b.bound(what))), nil
}

// Open opens a sealed value; ErrRejected when it was sealed with another
// key or as something else, or is damaged.
func (b *Box) Open(what, sealed string) ([]byte, error) {
	if !Sealed(sealed) {
		return nil, ErrRejected
	}
	data, err := b64.DecodeString(strings.TrimRight(sealed[len(sealedPrefix):], "\r\n"))
	if err != nil || len(data) < b.aead.NonceSize() {
		return nil, ErrRejected
	}
	plain, err := b.aead.Open(nil, data[:b.aead.NonceSize()], data[b.aead.NonceSize():], b.bound(what))
	if err != nil {
		return nil, ErrRejected
	}
	return plain, nil
}

// bound is the additional data of a value: the directory's id and what the
// value is, with the first one's length so the two never run together.
func (b *Box) bound(what string) []byte {
	return fmt.Appendf(nil, "%s%d.%s.%s", sealedPrefix, len(b.id), b.id, what)
}
