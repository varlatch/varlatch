// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
)

func sealPush(t *testing.T, key []byte, plain string, c envelope.Context) string {
	t.Helper()
	env, err := envelope.Seal(key, []byte(plain), c)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func insertPush(t *testing.T, store *storage.DB, id, hashDigit, sealed string, version int64) {
	t.Helper()
	pushExec(t, store, `INSERT OR IGNORE INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')`)
	pushExec(t, store, `INSERT INTO push_subscriptions (id, identity_id, auth_session_id, endpoint_hash, subscription_envelope, root_kek_version, created_at) VALUES (?, 'idn_a', 'ses_a', ?, ?, ?, 1)`,
		id, strings.Repeat(hashDigit, 64), sealed, version)
}

func insertPushKey(t *testing.T, store *storage.DB, sealed string, version int64) {
	t.Helper()
	pushExec(t, store, `INSERT INTO push_keys (id, public_key, private_envelope, root_kek_version, created_at) VALUES (1, ?, ?, ?, 1)`, strings.Repeat("B", 87), sealed, version)
}

func pushExec(t *testing.T, store *storage.DB, q string, args ...any) {
	t.Helper()
	if err := store.Write(context.Background(), func(tx *storage.Tx) error {
		_, err := tx.ExecContext(context.Background(), q, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func pushEngine(t *testing.T, store *storage.DB, k1 []byte, instID string) (*Engine, []byte) {
	t.Helper()
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_a", "org-a")
	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(context.Background(), w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	return &Engine{Writer: w, RootKeys: ring}, k2
}

// A rotation rewraps the phone notifications' signing key and every
// subscription sealed under the active Root KEK, also one chosen after the
// verify step, and leaves one that was already unreadable as it is.
func TestRotationRewrapsPush(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	eng, k2 := pushEngine(t, store, k1, instID)
	stale := sealPush(t, envelope.GenerateKey(), "stale", envelope.PushSubscriptionContext("psh_stale", "idn_a"))
	insertPushKey(t, store, sealPush(t, k1, "key", envelope.PushKeyContext()), 1)
	insertPush(t, store, "psh_early", "a", sealPush(t, k1, "early", envelope.PushSubscriptionContext("psh_early", "idn_a")), 1)
	insertPush(t, store, "psh_stale", "b", stale, 7)
	eng.beforeSwitch = func() error {
		insertPush(t, store, "psh_late", "c", sealPush(t, k1, "late", envelope.PushSubscriptionContext("psh_late", "idn_a")), 1)
		return nil
	}
	res, err := eng.Run(ctx, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.PushRewrapped != 3 {
		t.Fatalf("PushRewrapped = %d, want 3", res.PushRewrapped)
	}
	open := func(q string, c envelope.Context, want string) {
		t.Helper()
		var sealed string
		var version int64
		if err := store.Reader().QueryRowContext(ctx, q).Scan(&sealed, &version); err != nil || version != 2 {
			t.Fatalf("version %d, %v", version, err)
		}
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(sealed), &env); err != nil {
			t.Fatal(err)
		}
		if p, err := envelope.Open(k2, env, c); err != nil || string(p) != want {
			t.Fatalf("%s: %v", want, err)
		}
	}
	open("SELECT private_envelope, root_kek_version FROM push_keys", envelope.PushKeyContext(), "key")
	for _, name := range []string{"early", "late"} {
		open("SELECT subscription_envelope, root_kek_version FROM push_subscriptions WHERE id = 'psh_"+name+"'", envelope.PushSubscriptionContext("psh_"+name, "idn_a"), name)
	}
	var sealed string
	if err := store.Reader().QueryRowContext(ctx, "SELECT subscription_envelope FROM push_subscriptions WHERE id = 'psh_stale' AND root_kek_version = 7").Scan(&sealed); err != nil || sealed != stale {
		t.Fatalf("the unreadable one changed: %v", err)
	}
}

// What does not open fails the verify step before anything is switched, and
// the error names it, never an address.
func TestRotationVerifyFailurePush(t *testing.T) {
	store, k1, instID := openTestStore(t)
	eng, _ := pushEngine(t, store, k1, instID)
	insertPushKey(t, store, sealPush(t, envelope.GenerateKey(), "key", envelope.PushKeyContext()), 1)
	insertPush(t, store, "psh_moved", "a", sealPush(t, k1, "https://push.example/secret-address", envelope.PushSubscriptionContext("psh_other", "idn_a")), 1)
	_, err := eng.Run(context.Background(), nil)
	var ve *VerifyError
	if !errors.As(err, &ve) || strings.Join(ve.PushIDs, ",") != "push-key,psh_moved" {
		t.Fatalf("Run = %v", err)
	}
	if !strings.Contains(err.Error(), "2 phone notification secret(s) did not open under Root KEK version 1") || strings.Contains(err.Error(), "secret-address") {
		t.Fatalf("error = %q", err)
	}
}
