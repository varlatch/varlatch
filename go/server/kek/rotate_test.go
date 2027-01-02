// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/orgs"
	"github.com/varlatch/varlatch/go/server/write"
)

func openTestStore(t *testing.T) (*storage.DB, []byte, string) {
	t.Helper()
	store, instID, k1 := openTestDB(t)
	return store, k1, instID
}

func writeKeyFile(t *testing.T, path string, key []byte) {
	t.Helper()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testWriter(t *testing.T, store *storage.DB) *write.Writer {
	t.Helper()
	return &write.Writer{Store: store, Gates: write.NewGates()}
}

func makeCanaryJSON(t *testing.T, key []byte, instID string) string {
	t.Helper()
	c, err := envelope.NewCanary(key, instID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func insertOrgWithValue(t *testing.T, store *storage.DB, key []byte, ver int64, orgID, slug string) (orgKEK []byte, valueEnv envelope.EncryptedValue) {
	t.Helper()
	ctx := context.Background()
	k, wrapped, err := envelope.WrapOrgKEK(key, orgID)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := json.Marshal(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
			ID:             orgID,
			Slug:           slug,
			Name:           slug,
			WrappedOrgKek:  sql.NullString{String: string(wb), Valid: true},
			RootKekVersion: ver,
		})
	}); err != nil {
		t.Fatal(err)
	}
	ev, err := envelope.EncryptValue(k, orgID, "val_1", "ver_1", []byte("secret-payload-"+orgID))
	if err != nil {
		t.Fatal(err)
	}
	return k, ev
}

func insertDestroyedOrg(t *testing.T, store *storage.DB, ver int64, orgID, slug string) {
	t.Helper()
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		now := time.Now().UnixMicro()
		_, err := tx.ExecContext(ctx,
			`INSERT INTO organizations (id, slug, name, wrapped_org_kek, org_kek_destroyed_at, deleted_at, root_kek_version) VALUES (?, ?, ?, NULL, ?, ?, ?)`,
			orgID, slug, slug, now, now, ver)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRotationFullLifecycleAndPostFinishIsolation(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)

	// Seed 2 live orgs + 1 destroyed org + 1 signing key + 1 draining audit export.
	_, ev1 := insertOrgWithValue(t, store, k1, 1, "org_a", "org-a")
	_, ev2 := insertOrgWithValue(t, store, k1, 1, "org_b", "org-b")
	insertDestroyedOrg(t, store, 1, "org_gone", "org-gone")

	jwtPlain := []byte(`{"kty":"EC","d":"test-private-key"}`)
	jwtEnv, err := envelope.Seal(k1, jwtPlain, envelope.JWTSigningKeyContext("sk_1"))
	if err != nil {
		t.Fatal(err)
	}
	jwtRaw, _ := json.Marshal(jwtEnv)

	drainPlain := []byte(`{"accessKeyId":"AK","secretAccessKey":"SK"}`)
	drainEnv, err := envelope.Seal(k1, drainPlain, envelope.AuditExportDrainContext("org_gone", "aex_1"))
	if err != nil {
		t.Fatal(err)
	}
	drainRaw, _ := json.Marshal(drainEnv)

	if err := store.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO identities (id, kind, name, installation_admin) VALUES ('idn_1', 'human', 'Admin', 1)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO signing_keys (id, algorithm, public_jwk, private_key_wrapped) VALUES (?, 'ES256', '{}', ?)`,
			"sk_1", string(jwtRaw)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO audit_exports (id, organization_id, endpoint, region, bucket, prefix, path_style, credential_envelope, stream_id, stream_started_at, cursor_order, state, drain_deadline, created_by)
			 VALUES (?, ?, 'https://s3.example', 'us-east-1', 'bkt', '', 0, ?, 'st_1', 1, 0, 'draining', ?, 'idn_1')`,
			"aex_1", "org_gone", string(drainRaw), time.Now().Add(time.Hour).UnixMicro())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Step 1: Begin (inserts pending v2 + Custody Attestation in one tx).
	k2 := envelope.GenerateKey()
	c2JSON := makeCanaryJSON(t, k2, instID)
	beg, err := BeginRecord(ctx, w, nil, 2, c2JSON, "copy", time.Now)
	if err != nil {
		t.Fatalf("BeginRecord: %v", err)
	}
	if beg.FromVersion != 1 || beg.ToVersion != 2 || beg.Attestation.KeyVersion == nil || *beg.Attestation.KeyVersion != 2 {
		t.Fatalf("unexpected BeginRecord result: %+v", beg)
	}

	// Duplicate begin must be refused (both in command check and DB partial unique index).
	k3 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 3, makeCanaryJSON(t, k3, instID), "copy", time.Now); err == nil {
		t.Fatal("second BeginRecord while pending succeeded")
	}

	// Load both keys via Load.
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &Engine{Writer: w, RootKeys: ring}

	// During idle+pending, HMAC write key is still k1.
	if string(ring.HMACWriteKey()) != string(k1) {
		t.Fatal("HMACWriteKey before rewrapping should be k1")
	}

	var phases []string
	eng.afterStartRewrap = func() error {
		// From start of rewrapping, HMAC write key is k2 and verify keys are [k2, k1].
		if string(ring.HMACWriteKey()) != string(k2) {
			t.Fatal("HMACWriteKey during rewrapping should be k2")
		}
		if len(ring.HMACVerifyKeys()) != 2 {
			t.Fatalf("HMACVerifyKeys during rewrapping len = %d, want 2", len(ring.HMACVerifyKeys()))
		}
		return nil
	}

	res, err := eng.Run(ctx, func(p Progress) { phases = append(phases, p.Phase) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.FromVersion != 1 || res.ToVersion != 2 || res.OrganizationsRewrapped != 3 || res.SigningKeysRewrapped != 1 || res.DrainsRewrapped != 1 {
		t.Fatalf("unexpected RunResult: %+v", res)
	}

	// After switch: k1 stays loaded as retired for HMAC checks; HMACWriteKey is k2.
	if st := ring.Rotation(); st.State != "idle" || st.Active != 2 || st.Retired != 1 {
		t.Fatalf("post-switch ring rotation = %+v", st)
	}
	if string(ring.HMACWriteKey()) != string(k2) || len(ring.HMACVerifyKeys()) != 2 {
		t.Fatal("post-switch HMAC keys wrong")
	}

	// Verify custody status now sees v2 attested.
	cs, err := custody.StatusOf(ctx, store.Reader())
	if err != nil {
		t.Fatal(err)
	}
	if cs.RootKEKVersion != 2 || cs.Attestations["root-kek"] == nil || *cs.Attestations["root-kek"].KeyVersion != 2 {
		t.Fatalf("post-switch custody status = %+v", cs)
	}

	// Verify old data still opens under k2, and k1 opens NOTHING current!
	inst, err := query.New(store.Reader()).GetInstallation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var activeCanary envelope.Envelope
	_ = json.Unmarshal([]byte(inst.KekCanary), &activeCanary)
	if !envelope.VerifyCanary(k2, activeCanary, instID) {
		t.Fatal("k2 does not open active canary")
	}
	if envelope.VerifyCanary(k1, activeCanary, instID) {
		t.Fatal("retired k1 still opens active canary")
	}

	orgs, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if o.RootKekVersion != 2 {
			t.Fatalf("org %s root_kek_version = %d, want 2", o.ID, o.RootKekVersion)
		}
		if !o.WrappedOrgKek.Valid {
			continue
		}
		var env envelope.Envelope
		_ = json.Unmarshal([]byte(o.WrappedOrgKek.String), &env)
		if _, err := envelope.UnwrapOrgKEK(k1, env, o.ID); err == nil {
			t.Fatalf("retired k1 still opens org %s KEK", o.ID)
		}
		orgK, err := envelope.UnwrapOrgKEK(k2, env, o.ID)
		if err != nil {
			t.Fatalf("active k2 failed to open org %s KEK: %v", o.ID, err)
		}
		var ev envelope.EncryptedValue
		if o.ID == "org_a" {
			ev = ev1
		} else {
			ev = ev2
		}
		plain, err := envelope.DecryptValue(orgK, o.ID, "val_1", "ver_1", ev)
		if err != nil || string(plain) != "secret-payload-"+o.ID {
			t.Fatalf("old value for %s failed to decrypt after rotation: %q %v", o.ID, plain, err)
		}
	}

	// Signing key and draining audit export open under k2, NOT k1.
	var skRaw string
	if err := store.Reader().QueryRow("SELECT private_key_wrapped FROM signing_keys WHERE id = 'sk_1'").Scan(&skRaw); err != nil {
		t.Fatal(err)
	}
	var skEnv envelope.Envelope
	_ = json.Unmarshal([]byte(skRaw), &skEnv)
	if _, err := envelope.Open(k1, skEnv, envelope.JWTSigningKeyContext("sk_1")); err == nil {
		t.Fatal("retired k1 still opens signing key")
	}
	if p, err := envelope.Open(k2, skEnv, envelope.JWTSigningKeyContext("sk_1")); err != nil || string(p) != string(jwtPlain) {
		t.Fatalf("k2 signing key open = %q %v", p, err)
	}

	var drRaw string
	if err := store.Reader().QueryRow("SELECT credential_envelope FROM audit_exports WHERE id = 'aex_1'").Scan(&drRaw); err != nil {
		t.Fatal(err)
	}
	var drEnv envelope.Envelope
	_ = json.Unmarshal([]byte(drRaw), &drEnv)
	if _, err := envelope.Open(k1, drEnv, envelope.AuditExportDrainContext("org_gone", "aex_1")); err == nil {
		t.Fatal("retired k1 still opens draining audit export")
	}
	if p, err := envelope.Open(k2, drEnv, envelope.AuditExportDrainContext("org_gone", "aex_1")); err != nil || string(p) != string(drainPlain) {
		t.Fatalf("k2 drain open = %q %v", p, err)
	}

	// RecordRetiredIfNeeded is idempotent.
	rec1, err := RecordRetiredIfNeeded(ctx, w)
	if err != nil || len(rec1) != 1 || rec1[0] != 1 {
		t.Fatalf("RecordRetiredIfNeeded first = %v %v", rec1, err)
	}
	rec2, err := RecordRetiredIfNeeded(ctx, w)
	if err != nil || len(rec2) != 0 {
		t.Fatalf("RecordRetiredIfNeeded second = %v %v", rec2, err)
	}

	// Verify audit events exist and contain zero key material.
	hex1, hex2 := hex.EncodeToString(k1), hex.EncodeToString(k2)
	rows, err := store.Reader().Query("SELECT event_type, COALESCE(metadata, '') FROM audit_events")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]int{}
	for rows.Next() {
		var typ, meta string
		if err := rows.Scan(&typ, &meta); err != nil {
			t.Fatal(err)
		}
		seen[typ]++
		if strings.Contains(meta, hex1) || strings.Contains(meta, hex2) {
			t.Fatalf("audit event %s leaked key material", typ)
		}
	}
	for _, want := range []string{"installation.custody_attested", RotationStartedEvent, RotatedEvent, RetiredEvent} {
		if seen[want] != 1 {
			t.Fatalf("audit event %s count = %d, want 1", want, seen[want])
		}
	}

	// Abort after switch must refuse.
	if _, err := eng.Abort(ctx, nil); !errors.Is(err, ErrNoInFlightRotation) {
		t.Fatalf("Abort after switch = %v, want ErrNoInFlightRotation", err)
	}
}

func TestRotationVerifyFailureStaysInVerifyingAndCanAbort(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)

	insertOrgWithValue(t, store, k1, 1, "org_ok", "org-ok")
	insertOrgWithValue(t, store, k1, 1, "org_corrupt", "org-corrupt")

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &Engine{
		Writer:   w,
		RootKeys: ring,
		afterVerifyState: func() error {
			// Corrupt org_corrupt's wrapped KEK right as verifying starts.
			return store.Write(ctx, func(tx *storage.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE organizations SET wrapped_org_kek = json_set(wrapped_org_kek, '$.ciphertext', 'AAAA') WHERE id = 'org_corrupt'`)
				return err
			})
		},
	}

	_, err := eng.Run(ctx, nil)
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %v", err)
	}
	if len(ve.OrganizationIDs) != 1 || ve.OrganizationIDs[0] != "org_corrupt" {
		t.Fatalf("VerifyError IDs = %v, want [org_corrupt]", ve.OrganizationIDs)
	}
	if strings.Contains(err.Error(), hex.EncodeToString(k1)) || strings.Contains(err.Error(), hex.EncodeToString(k2)) {
		t.Fatal("VerifyError leaked key material")
	}

	// Installation must remain in verifying, active version still 1.
	inst, err := query.New(store.Reader()).GetInstallation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inst.KeyRotationState != "verifying" || inst.RootKekVersion != 1 {
		t.Fatalf("after verify failure: state=%q ver=%d", inst.KeyRotationState, inst.RootKekVersion)
	}
}

func TestRotationAbortStates(t *testing.T) {
	ctx := context.Background()

	t.Run("abort from pending", func(t *testing.T) {
		store, k1, instID := openTestStore(t)
		w := testWriter(t, store)
		k2 := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		eng := &Engine{Writer: w, RootKeys: ring}
		res, err := eng.Abort(ctx, nil)
		if err != nil {
			t.Fatalf("Abort from pending: %v", err)
		}
		if res.Stage != "pending" || res.OrganizationsRewrappedBack != 0 || res.HadHMACWindow {
			t.Fatalf("unexpected AbortResult: %+v", res)
		}
		if _, err := query.New(store.Reader()).GetInFlightRootKEKVersion(ctx); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("pending row still exists: %v", err)
		}
	})

	t.Run("abort mid-rewrap and resume aborting", func(t *testing.T) {
		store, k1, instID := openTestStore(t)
		w := testWriter(t, store)
		insertOrgWithValue(t, store, k1, 1, "org_1", "org-1")
		insertOrgWithValue(t, store, k1, 1, "org_2", "org-2")
		insertDestroyedOrg(t, store, 1, "org_3", "org-3")

		k2 := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)

		// Stop after rewrapping 2 orgs to simulate crash mid-rewrap.
		stopErr := errors.New("simulated crash")
		eng := &Engine{
			Writer:   w,
			RootKeys: ring,
			afterOrgRewrap: func(_ string, done, _ int) error {
				if done == 2 {
					return stopErr
				}
				return nil
			},
		}
		if _, err := eng.Run(ctx, nil); !errors.Is(err, stopErr) {
			t.Fatalf("Run = %v, want simulated crash", err)
		}

		// Start abort, simulate crash after marking aborting and moving 1 org back.
		engAbort1 := &Engine{
			Writer:   w,
			RootKeys: ring,
			afterAbortOrg: func(_ string, done, _ int) error {
				if done == 1 {
					return stopErr
				}
				return nil
			},
		}
		if _, err := engAbort1.Abort(ctx, nil); !errors.Is(err, stopErr) {
			t.Fatalf("Abort1 = %v, want simulated crash", err)
		}
		// While aborting, forward Run MUST refuse (ADR 1b restart table).
		engForward := &Engine{Writer: w, RootKeys: ring}
		if _, err := engForward.Run(ctx, nil); err == nil {
			t.Fatal("Run succeeded while aborting")
		}
		// Ring must be in aborting state (HMACWriteKey back to k1).
		if string(ring.HMACWriteKey()) != string(k1) {
			t.Fatal("HMACWriteKey while aborting should be k1")
		}

		// Resume abort to completion.
		engAbort2 := &Engine{Writer: w, RootKeys: ring}
		res, err := engAbort2.Abort(ctx, nil)
		if err != nil {
			t.Fatalf("Abort2 resume: %v", err)
		}
		if res.FromVersion != 1 || res.ToVersion != 2 || !res.HadHMACWindow {
			t.Fatalf("unexpected resumed AbortResult: %+v", res)
		}

		// Every org must be back on v1 and openable under k1.
		orgs, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range orgs {
			if o.RootKekVersion != 1 {
				t.Fatalf("org %s still on version %d after abort", o.ID, o.RootKekVersion)
			}
			if o.WrappedOrgKek.Valid {
				var env envelope.Envelope
				_ = json.Unmarshal([]byte(o.WrappedOrgKek.String), &env)
				if _, err := envelope.UnwrapOrgKEK(k1, env, o.ID); err != nil {
					t.Fatalf("org %s did not open under k1 after abort: %v", o.ID, err)
				}
			}
		}
		inst, err := query.New(store.Reader()).GetInstallation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if inst.KeyRotationState != "idle" || inst.RootKekVersion != 1 {
			t.Fatalf("after abort: state=%q ver=%d", inst.KeyRotationState, inst.RootKekVersion)
		}
		// After abort finishes, a new BeginRecord for version 2 works cleanly.
		k2b := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2b, instID), "copy", time.Now); err != nil {
			t.Fatalf("BeginRecord after abort: %v", err)
		}
	})
}

func TestReadStatusDetectsAllStates(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	dir := t.TempDir()
	p1 := filepath.Join(dir, "root-kek")
	p2 := filepath.Join(dir, "root-kek-next")

	writeKeyFile(t, p1, k1)
	st, err := ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Open || st.Unfinished || st.ActiveVersion != 1 {
		t.Fatalf("clean status: %+v", st)
	}

	// Stray root-kek-next with no pending row.
	k2 := envelope.GenerateKey()
	writeKeyFile(t, p2, k2)
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if !st.StrayNext || !st.Open {
		t.Fatalf("stray status: %+v", st)
	}

	// Begin -> pending with matching root-kek-next.
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, true)
	if err != nil {
		t.Fatal(err)
	}
	if st.InFlightVersion != 2 || st.InFlightState != "pending" || st.NextWrong || !st.Open {
		t.Fatalf("pending status: %+v", st)
	}
}

// TestReadStatusLeftoverNewRemedy: a leftover root-kek.new from an
// interrupted finish names `rotate finish` on a host, and `admin kek
// promote` in a one-off container in the image, where /keys is read-only
// and finish never removes it.
func TestReadStatusLeftoverNewRemedy(t *testing.T) {
	ctx := context.Background()
	store, k1, _ := openTestStore(t)
	dir := t.TempDir()
	p1 := filepath.Join(dir, "root-kek")
	p2 := filepath.Join(dir, "root-kek-next")
	writeKeyFile(t, p1, k1)
	writeKeyFile(t, p1+".new", envelope.GenerateKey())

	st, err := ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if !st.LeftoverNew || st.NewFile != p1+".new" || !strings.Contains(st.NextAction, "rotate finish") || strings.Contains(st.NextAction, "on the host") {
		t.Fatalf("host status = %+v, want leftoverNew and `rotate finish`", st)
	}

	t.Setenv(keyenv.ImageMarker, "1")
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if !st.LeftoverNew || !strings.Contains(st.NextAction, "`varlatchd admin kek promote` in a one-off container") || strings.Contains(st.NextAction, "`varlatchd admin kek rotate finish` to remove it") {
		t.Fatalf("image status next action = %q, want promote and no `rotate finish`", st.NextAction)
	}
	if st.ActiveKeyFile != p1 {
		t.Fatalf("active key file = %q, want %s", st.ActiveKeyFile, p1)
	}

	// root-kek loses the active key. With neither file holding it, the
	// remedy never advises deleting root-kek.new, on a host or in the image,
	// and gives the check to run.
	writeKeyFile(t, p1, envelope.GenerateKey())
	for _, image := range []string{"", "1"} {
		t.Setenv(keyenv.ImageMarker, image)
		st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
		if err != nil {
			t.Fatal(err)
		}
		if st.ActiveKeyFile != "" || !strings.Contains(st.NextAction, "do not delete "+p1+".new") || !strings.Contains(st.NextAction, "kek verify --file") || strings.Contains(st.NextAction, "remove it") {
			t.Fatalf("image=%q status with no file holding version 1 = %+v, want no deletion advice", image, st)
		}
		// A staged copy is never advised for deletion either.
		staged := StagedPrefix(p1) + "abc"
		writeKeyFile(t, staged, envelope.GenerateKey())
		st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.StagedFiles) != 1 || st.StagedFiles[0].Path != staged || st.StagedFiles[0].Version != 0 || !strings.Contains(st.NextAction, "do not delete") || !strings.Contains(st.NextAction, staged) || strings.Contains(st.NextAction, "remove it") {
			t.Fatalf("image=%q status with a staged copy = %+v, want it named and not advised for deletion", image, st)
		}
		if err := os.Remove(staged); err != nil {
			t.Fatal(err)
		}
	}

	// root-kek.new holds the active key: status names it as the active key
	// file and says to copy it, never to delete it.
	writeKeyFile(t, p1+".new", k1)
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveKeyFile != p1+".new" || st.NewVersion != 1 || !strings.Contains(st.NextAction, "do not delete it") || !strings.Contains(st.NextAction, "Copy it to "+p2) {
		t.Fatalf("status with root-kek.new holding version 1 = %+v, want it named and kept", st)
	}

	// A staged copy is read for its version too: holding version 1 (and
	// root-kek.new not), it is the active key file and named as the copy
	// to keep.
	writeKeyFile(t, p1+".new", envelope.GenerateKey())
	staged := StagedPrefix(p1) + "xyz"
	writeKeyFile(t, staged, k1)
	st, err = ReadStatus(ctx, store.Reader(), p1, p2, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.StagedFiles) != 1 || st.StagedFiles[0].Path != staged || st.StagedFiles[0].Version != 1 || st.StagedFiles[0].Problem != "" ||
		st.NewVersion != 0 || st.ActiveKeyFile != staged || !strings.Contains(st.NextAction, "the leftover "+staged+" does: do not delete it") {
		t.Fatalf("status with a staged copy holding version 1 = %+v, want its version and it named as the copy to keep", st)
	}
}

// TestRotationKeyRingUpdatesAtomicallyWithinStateTx verifies ADR-0066 1c's
// timing invariant (P3-5): a write job that runs immediately after a state
// transition commits on storage.DB's single writer already observes the
// updated KeyRing HMACWriteKey, with zero gap between DB state and KeyRing.
func TestRotationKeyRingUpdatesAtomicallyWithinStateTx(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_sync", "org-sync")

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)

	// Observe the exact HMACWriteKey visible to the very next writer job after
	// idle -> rewrapping, and again after pending -> aborting.
	stopErr := errors.New("stop after transition")
	eng := &Engine{
		Writer:   w,
		RootKeys: ring,
		afterStartRewrap: func() error {
			return w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
				inst, err := query.New(tx).GetInstallation(ctx)
				if err != nil {
					return err
				}
				if inst.KeyRotationState != "rewrapping" {
					t.Fatalf("expected DB state rewrapping, got %q", inst.KeyRotationState)
				}
				if string(ring.HMACWriteKey()) != string(k2) {
					t.Fatal("next writer tx after idle->rewrapping saw wrong HMACWriteKey")
				}
				return stopErr
			})
		},
		afterAbortStart: func() error {
			return w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
				inf, err := query.New(tx).GetInFlightRootKEKVersion(ctx)
				if err != nil {
					return err
				}
				if inf.State != "aborting" {
					t.Fatalf("expected DB in-flight state aborting, got %q", inf.State)
				}
				if string(ring.HMACWriteKey()) != string(k1) {
					t.Fatal("next writer tx after pending->aborting saw wrong HMACWriteKey")
				}
				return stopErr
			})
		},
	}
	if _, err := eng.Run(ctx, nil); !errors.Is(err, stopErr) {
		t.Fatalf("Run = %v, want stopErr", err)
	}
	if _, err := eng.Abort(ctx, nil); !errors.Is(err, stopErr) {
		t.Fatalf("Abort = %v, want stopErr", err)
	}
}

func realDiskFullErr(t *testing.T) error {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "full.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TABLE t (b BLOB); PRAGMA max_page_count = 3`); err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`INSERT INTO t VALUES (?)`, make([]byte, 1<<20))
	if !storage.IsDiskFull(err) {
		t.Fatalf("expected SQLITE_FULL error, got %v", err)
	}
	return err
}

// TestRotationRunStateTxRestoresRingOnCommitFailure verifies P2-3: when a
// sibling job in the same storage.DB batch returns a non-own SQLite error
// (forcing the whole batch to roll back AFTER runStateTx updated KeyRing),
// runStateTx restores KeyRing to its previous rotation state.
func TestRotationRunStateTxRestoresRingOnCommitFailure(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	ring.UpdateRotation(1, 2, 0, "idle", false, false)
	eng := &Engine{Writer: w, RootKeys: ring}
	diskFull := realDiskFullErr(t)

	// Hold the single writer open while we enqueue both runStateTx and a
	// failing sibling job so both execute in the same SQLite batch.
	inBlocker := make(chan struct{})
	releaseBlocker := make(chan struct{})
	blockerDone := make(chan error, 1)
	go func() {
		blockerDone <- store.Write(ctx, func(tx *storage.Tx) error {
			close(inBlocker)
			<-releaseBlocker
			return nil
		})
	}()
	<-inBlocker

	stateTxRan := false
	stateTxDone := make(chan error, 1)
	siblingDone := make(chan error, 1)
	go func() {
		stateTxDone <- eng.runStateTx(ctx, func(ctx context.Context, tx *storage.Tx) error {
			stateTxRan = true
			return query.New(tx).UpdateInstallationRotationState(ctx, "rewrapping")
		}, 1, 2, 0, "rewrapping", false, false)
	}()
	// Give the goroutine a moment to enqueue on the writer channel before the sibling.
	time.Sleep(25 * time.Millisecond)
	go func() {
		siblingDone <- store.Write(ctx, func(tx *storage.Tx) error {
			return diskFull
		})
	}()
	time.Sleep(25 * time.Millisecond)
	close(releaseBlocker)

	if err := <-blockerDone; err != nil {
		t.Fatalf("blocker write: %v", err)
	}
	stateErr := <-stateTxDone
	sibErr := <-siblingDone
	if !stateTxRan {
		t.Fatal("runStateTx callback never ran")
	}
	if stateErr == nil || sibErr == nil {
		t.Fatalf("expected batch rollback error for both jobs, got stateErr=%v sibErr=%v", stateErr, sibErr)
	}
	// KeyRing MUST have been restored to idle (HMACWriteKey back to k1).
	rot := ring.Rotation()
	if rot.State != "idle" || rot.Active != 1 || rot.Pending != 2 || rot.Aborting {
		t.Fatalf("KeyRing not restored after commit failure: %+v", rot)
	}
	if string(ring.HMACWriteKey()) != string(k1) {
		t.Fatal("HMACWriteKey not restored to k1 after commit failure")
	}
	// And DB state MUST still be idle.
	inst, err := query.New(store.Reader()).GetInstallation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inst.KeyRotationState != "idle" {
		t.Fatalf("DB state = %q, want idle after batch rollback", inst.KeyRotationState)
	}
}

// TestRotationVerifyFailureSigningKeyAndDrainingExport verifies P3-8: corrupt
// signing_keys or draining audit_exports fail in verifying with *VerifyError
// naming the failing IDs (never key material) without committing the switch.
func TestRotationVerifyFailureSigningKeyAndDrainingExport(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_ok", "org-ok")

	wrongKey := envelope.GenerateKey()
	badJWT, _ := envelope.Seal(wrongKey, []byte(`{"kty":"EC"}`), envelope.JWTSigningKeyContext("sk_bad"))
	badJWTRaw, _ := json.Marshal(badJWT)
	badDrain, _ := envelope.Seal(wrongKey, []byte(`{"accessKeyId":"A"}`), envelope.AuditExportDrainContext("org_ok", "aex_bad"))
	badDrainRaw, _ := json.Marshal(badDrain)
	now := time.Now().UnixMicro()
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO identities (id, kind, name) VALUES ('idn_ae', 'human', 'AE')`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO signing_keys (id, algorithm, public_jwk, private_key_wrapped) VALUES ('sk_bad', 'ES256', '{}', ?)`,
			string(badJWTRaw)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO audit_exports (id, organization_id, endpoint, region, bucket, prefix, path_style, credential_envelope, stream_id, stream_started_at, cursor_order, state, drain_deadline, created_by)
			 VALUES ('aex_bad', 'org_ok', 'https://s3.example', 'us-east-1', 'bkt', 'p/', 0, ?, 'st_bad', 1, 0, 'draining', ?, 'idn_ae')`,
			string(badDrainRaw), now+1_000_000)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &Engine{Writer: w, RootKeys: ring}

	_, err := eng.Run(ctx, nil)
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %v", err)
	}
	if len(ve.SigningKeyIDs) != 1 || ve.SigningKeyIDs[0] != "sk_bad" {
		t.Fatalf("SigningKeyIDs = %v, want [sk_bad]", ve.SigningKeyIDs)
	}
	if len(ve.AuditExportIDs) != 1 || ve.AuditExportIDs[0] != "aex_bad" {
		t.Fatalf("AuditExportIDs = %v, want [aex_bad]", ve.AuditExportIDs)
	}
	if strings.Contains(err.Error(), hex.EncodeToString(k1)) || strings.Contains(err.Error(), hex.EncodeToString(k2)) {
		t.Fatal("VerifyError leaked key material")
	}
	inst, _ := query.New(store.Reader()).GetInstallation(ctx)
	if inst.KeyRotationState != "verifying" || inst.RootKekVersion != 1 {
		t.Fatalf("expected state=verifying ver=1, got state=%q ver=%d", inst.KeyRotationState, inst.RootKekVersion)
	}
	// Abort from verifying still succeeds cleanly.
	if _, err := eng.Abort(ctx, nil); err != nil {
		t.Fatalf("Abort after verify failure: %v", err)
	}
}

// TestRotationAbortCancelsRunningRun verifies P2-4: calling Abort while Run is
// actively executing cancels Run, waits for it to stop, rewraps moved orgs back
// to N, and returns cleanly.
func TestRotationAbortCancelsRunningRun(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_c1", "org-c1")
	insertOrgWithValue(t, store, k1, 1, "org_c2", "org-c2")
	insertOrgWithValue(t, store, k1, 1, "org_c3", "org-c3")

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)

	paused := make(chan struct{})
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	eng := &Engine{
		Writer:   w,
		RootKeys: ring,
		afterOrgRewrap: func(_ string, done, _ int) error {
			if done == 1 {
				close(paused)
				// Wait until Abort cancels our runCtx (Engine cancels its internal runCtx).
				time.Sleep(150 * time.Millisecond)
			}
			return nil
		},
	}

	runErrCh := make(chan error, 1)
	go func() {
		_, err := eng.Run(runCtx, nil)
		runErrCh <- err
	}()
	<-paused

	res, err := eng.Abort(ctx, nil)
	if err != nil {
		t.Fatalf("Abort while Run active failed: %v", err)
	}
	runErr := <-runErrCh
	if runErr == nil {
		t.Fatal("expected cancelled Run to return error")
	}
	if !res.HadHMACWindow || res.FromVersion != 1 || res.ToVersion != 2 || res.OrganizationsRewrappedBack < 1 {
		t.Fatalf("unexpected AbortResult: %+v", res)
	}
	// Every organization must be back on v1 and open under k1.
	orgs, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if o.RootKekVersion != 1 {
			t.Fatalf("org %s still on version %d after abort", o.ID, o.RootKekVersion)
		}
		var env envelope.Envelope
		_ = json.Unmarshal([]byte(o.WrappedOrgKek.String), &env)
		if _, err := envelope.UnwrapOrgKEK(k1, env, o.ID); err != nil {
			t.Fatalf("org %s failed to open under k1 after abort: %v", o.ID, err)
		}
	}
}

// TestRotationConcurrencyOrgCreationAndHMAC verifies P2-4 / P3-b: concurrent
// Organization creation via orgs.CreateWithKeys and Idempotency HMAC
// writes/replays during forward rewrapping/verifying and during aborting stay
// consistent, deterministically execute while non-idle, and open cleanly.
func TestRotationConcurrencyOrgCreationAndHMAC(t *testing.T) {
	ctx := context.Background()

	runScenario := func(t *testing.T, doAbort bool) {
		store, k1, instID := openTestStore(t)
		w := testWriter(t, store)
		if err := store.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO identities (id, kind, name) VALUES ('idn_conc', 'human', 'Conc')`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 6; i++ {
			id := fmt.Sprintf("org_seed_%d", i)
			insertOrgWithValue(t, store, k1, 1, id, strings.ReplaceAll(id, "_", "-"))
		}
		k2 := envelope.GenerateKey()
		if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
			t.Fatal(err)
		}
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)
		ring.UpdateRotation(1, 2, 0, "idle", false, false)

		// Deterministic phase gates: each engine hook signals phaseReady and waits
		// on phaseDone until concurrent workers execute real orgs.CreateWithKeys
		// and write.Idempotent ops while the rotation is in that non-idle phase.
		type phaseGate struct {
			name     string
			ready    chan struct{}
			done     chan struct{}
			orgCount atomic.Int32
		}
		var gates []*phaseGate
		if doAbort {
			gates = []*phaseGate{
				{name: "rewrapping", ready: make(chan struct{}), done: make(chan struct{})},
				{name: "aborting", ready: make(chan struct{}), done: make(chan struct{})},
			}
		} else {
			gates = []*phaseGate{
				{name: "rewrapping", ready: make(chan struct{}), done: make(chan struct{})},
				{name: "verifying", ready: make(chan struct{}), done: make(chan struct{})},
			}
		}

		var wg sync.WaitGroup
		errCh := make(chan error, 64)
		var orgSeq atomic.Int32
		var idemSeq atomic.Int32

		runBurst := func(g *phaseGate) {
			var burstWG sync.WaitGroup
			// 2 concurrent org creators calling production orgs.CreateWithKeys
			for worker := 0; worker < 2; worker++ {
				burstWG.Add(1)
				go func() {
					defer burstWG.Done()
					for j := 0; j < 2; j++ {
						n := orgSeq.Add(1)
						slug := fmt.Sprintf("org-live-%s-%d", g.name, n)
						// Confirm DB rotation state is non-idle (or aborting row exists).
						inst, err := query.New(store.Reader()).GetInstallation(ctx)
						if err != nil {
							errCh <- err
							return
						}
						isNonIdle := inst.KeyRotationState != "idle"
						if !isNonIdle {
							if inf, ierr := query.New(store.Reader()).GetInFlightRootKEKVersion(ctx); ierr == nil && inf.State == "aborting" {
								isNonIdle = true
							}
						}
						if _, err := orgs.CreateWithKeys(ctx, w, ring, "idn_conc", slug, "Live "+slug); err != nil {
							errCh <- fmt.Errorf("CreateWithKeys(%s) in %s: %w", slug, g.name, err)
							return
						}
						if isNonIdle {
							g.orgCount.Add(1)
						}
					}
				}()
			}
			// Concurrent HMAC write + replay worker
			burstWG.Add(1)
			go func() {
				defer burstWG.Done()
				for j := 0; j < 3; j++ {
					n := idemSeq.Add(1)
					idemKey := fmt.Sprintf("idem_%s_%d", g.name, n)
					body := jsvalue.Object{{Key: "n", Value: float64(n)}}
					c1 := write.BodyClaim("idn_conc", "PUT values env/K", idemKey, body, ring)
					if _, _, err := write.Idempotent(ctx, store, c1, nil, func(tx *storage.Tx) (write.Response, error) {
						return write.Response{Status: 200, Payload: jsvalue.Object{{Key: "i", Value: float64(n)}}}, nil
					}); err != nil {
						errCh <- fmt.Errorf("idempotent write %s: %w", idemKey, err)
						return
					}
					c2 := write.BodyClaim("idn_conc", "PUT values env/K", idemKey, body, ring)
					_, replayed, err := write.Idempotent(ctx, store, c2, nil, func(tx *storage.Tx) (write.Response, error) {
						return write.Response{}, errors.New("should have replayed")
					})
					if err != nil || !replayed {
						errCh <- fmt.Errorf("idempotent replay %s: replayed=%v err=%v", idemKey, replayed, err)
						return
					}
				}
			}()
			burstWG.Wait()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, g := range gates {
				<-g.ready
				runBurst(g)
				close(g.done)
			}
		}()

		if doAbort {
			stopErr := errors.New("trigger abort")
			eng := &Engine{
				Writer:   w,
				RootKeys: ring,
				afterStartRewrap: func() error {
					close(gates[0].ready)
					<-gates[0].done
					return nil
				},
				afterOrgRewrap: func(_ string, done, _ int) error {
					if done == 2 {
						return stopErr
					}
					return nil
				},
				afterAbortStart: func() error {
					close(gates[1].ready)
					<-gates[1].done
					return nil
				},
			}
			if _, err := eng.Run(ctx, nil); !errors.Is(err, stopErr) {
				t.Fatalf("Run before abort = %v, want stopErr", err)
			}
			if _, err := eng.Abort(ctx, nil); err != nil {
				t.Fatalf("Abort = %v", err)
			}
		} else {
			eng := &Engine{
				Writer:   w,
				RootKeys: ring,
				afterStartRewrap: func() error {
					close(gates[0].ready)
					<-gates[0].done
					return nil
				},
				afterVerifyState: func() error {
					close(gates[1].ready)
					<-gates[1].done
					return nil
				},
			}
			if _, err := eng.Run(ctx, nil); err != nil {
				t.Fatalf("Run = %v", err)
			}
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent worker error: %v", err)
		}
		for _, g := range gates {
			if g.orgCount.Load() == 0 {
				t.Fatalf("expected >0 orgs created via orgs.CreateWithKeys during %s phase, got 0", g.name)
			}
		}

		wantVer := int64(2)
		wantKey := k2
		if doAbort {
			wantVer = 1
			wantKey = k1
		}
		rows, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range rows {
			if o.RootKekVersion != wantVer {
				t.Fatalf("org %s has version %d, want %d", o.ID, o.RootKekVersion, wantVer)
			}
			var env envelope.Envelope
			_ = json.Unmarshal([]byte(o.WrappedOrgKek.String), &env)
			if _, err := envelope.UnwrapOrgKEK(wantKey, env, o.ID); err != nil {
				t.Fatalf("org %s failed unwrap under version %d: %v", o.ID, wantVer, err)
			}
		}
	}

	t.Run("forward_switch", func(t *testing.T) { runScenario(t, false) })
	t.Run("abort", func(t *testing.T) { runScenario(t, true) })
}
