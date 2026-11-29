// SPDX-License-Identifier: Apache-2.0

package envelope

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
)

// KeyRing holds the Root KEK versions loaded in this process (ADR-0066
// Decision 1): one active version normally, or two while a rotation is in
// flight (the active version alongside a pending/aborting version, or the
// newly active version alongside the retired version kept for HMAC checks
// until `admin kek rotate finish`).
//
// All methods are safe for concurrent use by serving goroutines and the
// rotation coordinator. Returned key slices are owned by the ring and must
// not be modified by callers.
type KeyRing struct {
	mu             sync.RWMutex
	keys           map[int64][]byte
	active         int64
	pending        int64
	retired        int64
	state          string
	aborting       bool
	activeFromNext bool
}

// NewKeyRing creates a KeyRing holding a single active Root KEK at version.
// If version <= 0, version 1 is used.
func NewKeyRing(version int64, active []byte) *KeyRing {
	if version <= 0 {
		version = 1
	}
	r := &KeyRing{
		keys:   make(map[int64][]byte, 2),
		active: version,
		state:  "idle",
	}
	if len(active) > 0 {
		r.keys[version] = bytes.Clone(active)
	}
	return r
}

// EnsureKeyRing returns ring when non-nil, or a single-key KeyRing wrapping
// fallback at version 1. Callers that accept both a KeyRing and a legacy raw
// RootKEK slice use this so single-key tests and tools keep working.
func EnsureKeyRing(ring *KeyRing, fallback []byte) *KeyRing {
	if ring != nil {
		return ring
	}
	return NewKeyRing(1, fallback)
}

// SetKey stores a copy of key under version.
func (r *KeyRing) SetKey(version int64, key []byte) {
	if r == nil || version <= 0 || len(key) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.keys == nil {
		r.keys = make(map[int64][]byte, 2)
	}
	if old, ok := r.keys[version]; ok {
		clear(old)
	}
	r.keys[version] = bytes.Clone(key)
}

// RemoveKey zeroes and removes version from the ring.
func (r *KeyRing) RemoveKey(version int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.keys[version]; ok {
		clear(old)
		delete(r.keys, version)
	}
}

// UpdateRotation updates the ring's rotation state metadata atomically.
func (r *KeyRing) UpdateRotation(active, pending, retired int64, state string, aborting, activeFromNext bool) {
	if r == nil {
		return
	}
	if state == "" {
		state = "idle"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = active
	r.pending = pending
	r.retired = retired
	r.state = state
	r.aborting = aborting
	r.activeFromNext = activeFromNext
}

// RotationState is a consistent snapshot of the ring's rotation metadata.
type RotationState struct {
	Active         int64
	Pending        int64
	Retired        int64
	State          string
	Aborting       bool
	ActiveFromNext bool
}

// Rotation returns a snapshot of the ring's current rotation metadata.
func (r *KeyRing) Rotation() RotationState {
	if r == nil {
		return RotationState{Active: 1, State: "idle"}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return RotationState{
		Active:         r.active,
		Pending:        r.pending,
		Retired:        r.retired,
		State:          r.state,
		Aborting:       r.aborting,
		ActiveFromNext: r.activeFromNext,
	}
}

// Active returns the active Root KEK version and key bytes.
func (r *KeyRing) Active() (int64, []byte) {
	if r == nil {
		return 0, nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active, r.keys[r.active]
}

// Key returns the loaded key for version, if present.
func (r *KeyRing) Key(version int64) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.keys[version]
	return k, ok && len(k) > 0
}

// HasVersion reports whether version is loaded in the ring.
func (r *KeyRing) HasVersion(version int64) bool {
	_, ok := r.Key(version)
	return ok
}

// LoadedVersions returns all loaded key versions in ascending order.
func (r *KeyRing) LoadedVersions() []int64 {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]int64, 0, len(r.keys))
	for v, k := range r.keys {
		if len(k) > 0 {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

// ErrVersionNotLoaded formats the shared error when a requested Root KEK
// version is not present in a KeyRing.
func ErrVersionNotLoaded(version int64) error {
	return fmt.Errorf("Root KEK version %d is not loaded (either the key file for version %d is not loaded, or an Organization was created after a rollback; check which key files are loaded, start varlatchd, or run `varlatchd admin kek relabel`)", version, version)
}

// UnwrapOrgKEK opens an Organization's wrapped KEK using the loaded Root KEK
// matching version.
func (r *KeyRing) UnwrapOrgKEK(wrapped Envelope, organizationID string, version int64) ([]byte, error) {
	key, ok := r.Key(version)
	if !ok {
		return nil, fmt.Errorf("envelope: %w", ErrVersionNotLoaded(version))
	}
	return UnwrapOrgKEK(key, wrapped, organizationID)
}

// HMACWriteKey returns the Root KEK used to compute new approval and
// idempotency HMACs (ADR-0066 1c): the pending version (N+1) from the start of
// forward rewrapping through verifying, and the active version otherwise
// (which is N+1 after the switch and N while idle or aborting).
func (r *KeyRing) HMACWriteKey() []byte {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if (r.state == "rewrapping" || r.state == "verifying") && !r.aborting && r.pending > 0 {
		if k := r.keys[r.pending]; len(k) > 0 {
			return k
		}
	}
	return r.keys[r.active]
}

// HMACVerifyKeys returns the loaded Root KEKs to try when verifying a stored
// approval or idempotency HMAC (ADR-0066 1c), in priority order:
//   - forward rotation (rewrapping/verifying): [N+1, N]
//   - aborting: [N, N+1]
//   - post-switch before finish (retired N still loaded): [N+1, N]
//   - idle with pending N+1 loaded: [N, N+1]
//   - single key: [active]
func (r *KeyRing) HMACVerifyKeys() [][]byte {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var order []int64
	switch {
	case (r.state == "rewrapping" || r.state == "verifying") && !r.aborting && r.pending > 0:
		order = []int64{r.pending, r.active}
	case r.aborting && r.pending > 0:
		order = []int64{r.active, r.pending}
	case r.retired > 0:
		order = []int64{r.active, r.retired}
	case r.pending > 0:
		order = []int64{r.active, r.pending}
	default:
		order = []int64{r.active}
	}
	out := make([][]byte, 0, len(order))
	seen := make([]int64, 0, len(order))
	for _, v := range order {
		if v <= 0 || slices.Contains(seen, v) {
			continue
		}
		if k := r.keys[v]; len(k) > 0 {
			seen = append(seen, v)
			out = append(out, k)
		}
	}
	return out
}

// Clear zeroes all key material held by the ring.
func (r *KeyRing) Clear() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for v, k := range r.keys {
		clear(k)
		delete(r.keys, v)
	}
}
