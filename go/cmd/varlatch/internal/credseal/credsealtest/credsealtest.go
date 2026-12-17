// SPDX-License-Identifier: Apache-2.0

// Package credsealtest is a machine for tests of sealed credentials. Only
// tests import it.
package credsealtest

import (
	"bytes"
	"crypto/rand"
	"sync/atomic"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
)

// Machine is a key store in memory. Another Machine stands for another
// computer: it opens nothing this one sealed.
type Machine struct {
	// Err, when set, is every use's error: a key store that cannot be used
	// now.
	Err error
	// Unwraps counts the times a data key was asked for, from any
	// goroutine.
	Unwraps atomic.Int64

	secret []byte
}

// Use makes a new Machine this process's machine until the test ends.
func Use(t testing.TB) *Machine {
	t.Helper()
	m := &Machine{secret: make([]byte, 32)}
	_, _ = rand.Read(m.secret)
	before := credseal.Machine
	credseal.Machine = m
	t.Cleanup(func() { credseal.Machine = before })
	return m
}

// Kind is "test".
func (m *Machine) Kind() string { return "test" }

// Wrap hides dataKey with this machine's secret.
func (m *Machine) Wrap(dataKey []byte) (blob, wrapped []byte, err error) {
	if m.Err != nil {
		return nil, nil, m.Err
	}
	return bytes.Clone(m.secret[:8]), m.mix(dataKey), nil
}

// Unwrap is Wrap's inverse.
func (m *Machine) Unwrap(blob, wrapped []byte) ([]byte, error) {
	m.Unwraps.Add(1)
	if m.Err != nil {
		return nil, m.Err
	}
	if !bytes.Equal(blob, m.secret[:8]) {
		return nil, credseal.ErrRejected
	}
	return m.mix(wrapped), nil
}

func (m *Machine) mix(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ m.secret[i%len(m.secret)]
	}
	return out
}
