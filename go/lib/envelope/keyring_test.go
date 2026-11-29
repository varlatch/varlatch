// SPDX-License-Identifier: Apache-2.0

package envelope

import (
	"bytes"
	"slices"
	"testing"
)

func TestKeyRingSingleAndMultiVersion(t *testing.T) {
	k1 := GenerateKey()
	k2 := GenerateKey()

	r := NewKeyRing(1, k1)
	v, active := r.Active()
	if v != 1 || !bytes.Equal(active, k1) {
		t.Fatalf("Active = (%d, %x), want (1, k1)", v, active)
	}
	if !slices.Equal(r.LoadedVersions(), []int64{1}) {
		t.Fatalf("LoadedVersions = %v, want [1]", r.LoadedVersions())
	}

	// Unwrap org KEK under v1 succeeds; v2 fails cleanly until loaded.
	orgKEK1, wrapped1, err := WrapOrgKEK(k1, "org_one")
	if err != nil {
		t.Fatal(err)
	}
	got1, err := r.UnwrapOrgKEK(wrapped1, "org_one", 1)
	if err != nil || !bytes.Equal(got1, orgKEK1) {
		t.Fatalf("UnwrapOrgKEK v1: %v", err)
	}
	orgKEK2, wrapped2, err := WrapOrgKEK(k2, "org_two")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.UnwrapOrgKEK(wrapped2, "org_two", 2); err == nil {
		t.Fatal("expected error when version 2 is not loaded")
	}

	// Load v2 as pending (idle): HMAC writes still use v1, verify tries v1 then v2.
	r.SetKey(2, k2)
	r.UpdateRotation(1, 2, 0, "idle", false, false)
	if !slices.Equal(r.LoadedVersions(), []int64{1, 2}) {
		t.Fatalf("LoadedVersions = %v, want [1 2]", r.LoadedVersions())
	}
	got2, err := r.UnwrapOrgKEK(wrapped2, "org_two", 2)
	if err != nil || !bytes.Equal(got2, orgKEK2) {
		t.Fatalf("UnwrapOrgKEK v2: %v", err)
	}
	if !bytes.Equal(r.HMACWriteKey(), k1) {
		t.Fatal("idle+pending should write HMAC with active v1")
	}
	if vk := r.HMACVerifyKeys(); len(vk) != 2 || !bytes.Equal(vk[0], k1) || !bytes.Equal(vk[1], k2) {
		t.Fatalf("idle+pending HMACVerifyKeys order wrong: len=%d", len(vk))
	}

	// Forward rewrapping and verifying: HMAC writes use v2, verify tries v2 then v1.
	for _, st := range []string{"rewrapping", "verifying"} {
		r.UpdateRotation(1, 2, 0, st, false, false)
		if !bytes.Equal(r.HMACWriteKey(), k2) {
			t.Fatalf("%s should write HMAC with pending v2", st)
		}
		if vk := r.HMACVerifyKeys(); len(vk) != 2 || !bytes.Equal(vk[0], k2) || !bytes.Equal(vk[1], k1) {
			t.Fatalf("%s HMACVerifyKeys should be [v2, v1]", st)
		}
	}

	// Aborting: HMAC writes switch back to v1, verify tries v1 then v2.
	r.UpdateRotation(1, 2, 0, "rewrapping", true, false)
	if !bytes.Equal(r.HMACWriteKey(), k1) {
		t.Fatal("aborting should write HMAC with active v1")
	}
	if vk := r.HMACVerifyKeys(); len(vk) != 2 || !bytes.Equal(vk[0], k1) || !bytes.Equal(vk[1], k2) {
		t.Fatal("aborting HMACVerifyKeys should be [v1, v2]")
	}

	// Post-switch before finish: v2 active, v1 retired (loaded for HMAC only).
	r.UpdateRotation(2, 0, 1, "idle", false, true)
	if v, k := r.Active(); v != 2 || !bytes.Equal(k, k2) {
		t.Fatalf("post-switch Active = (%d), want 2", v)
	}
	if !bytes.Equal(r.HMACWriteKey(), k2) {
		t.Fatal("post-switch should write HMAC with active v2")
	}
	if vk := r.HMACVerifyKeys(); len(vk) != 2 || !bytes.Equal(vk[0], k2) || !bytes.Equal(vk[1], k1) {
		t.Fatal("post-switch HMACVerifyKeys should be [v2, v1]")
	}

	// After finish: v1 removed.
	r.RemoveKey(1)
	r.UpdateRotation(2, 0, 0, "idle", false, false)
	if !slices.Equal(r.LoadedVersions(), []int64{2}) {
		t.Fatalf("after finish LoadedVersions = %v, want [2]", r.LoadedVersions())
	}
	if vk := r.HMACVerifyKeys(); len(vk) != 1 || !bytes.Equal(vk[0], k2) {
		t.Fatal("after finish HMACVerifyKeys should be [v2]")
	}

	// Clear zeroes keys and yields no HMAC keys.
	r.Clear()
	if len(r.LoadedVersions()) != 0 {
		t.Fatalf("after Clear LoadedVersions = %v, want empty", r.LoadedVersions())
	}
	if len(r.HMACWriteKey()) != 0 || len(r.HMACVerifyKeys()) != 0 {
		t.Fatal("cleared KeyRing should return no HMAC keys")
	}
}
