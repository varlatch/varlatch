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
	"github.com/varlatch/varlatch/go/server/db/query"
)

// sealNotificationURL is a person's notification URL sealed under key, as
// notification_urls.url_envelope holds it.
func sealNotificationURL(t *testing.T, key []byte, identityID, url string) string {
	t.Helper()
	env, err := envelope.Seal(key, []byte(url), envelope.NotificationURLContext(identityID))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func insertNotificationURL(t *testing.T, store *storage.DB, identityID, sealed string, version int64) {
	t.Helper()
	if err := store.Write(context.Background(), func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO identities (id, kind, name) VALUES (?, 'human', ?)`, identityID, identityID); err != nil {
			return err
		}
		_, err := tx.ExecContext(context.Background(),
			`INSERT INTO notification_urls (identity_id, url_envelope, root_kek_version, created_at, updated_at) VALUES (?, ?, ?, 1, 1)`,
			identityID, sealed, version)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A rotation verifies every notification URL sealed under the active Root
// KEK before the switch, and rewraps each under the new one in the switch
// transaction, with its version: the ones there when it began, and one set
// after the verify step read them (sealed under the version still active).
// One labelled with a version that is no longer loaded (an older release
// rotated after a rollback) is left as it is: it is already unreadable.
func TestRotationRewrapsNotificationURLs(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_a", "org-a")

	const early, late, stale = "https://push.example/early-topic", "https://push.example/late-topic", "https://push.example/stale-topic"
	insertNotificationURL(t, store, "idn_early", sealNotificationURL(t, k1, "idn_early", early), 1)
	gone := envelope.GenerateKey()
	staleSealed := sealNotificationURL(t, gone, "idn_stale", stale)
	insertNotificationURL(t, store, "idn_stale", staleSealed, 7)

	k2 := envelope.GenerateKey()
	if _, err := BeginRecord(ctx, w, nil, 2, makeCanaryJSON(t, k2, instID), "copy", time.Now); err != nil {
		t.Fatal(err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &Engine{Writer: w, RootKeys: ring}
	eng.beforeSwitch = func() error {
		insertNotificationURL(t, store, "idn_late", sealNotificationURL(t, k1, "idn_late", late), 1)
		return nil
	}
	res, err := eng.Run(ctx, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.NotificationURLsRewrapped != 2 {
		t.Fatalf("NotificationURLsRewrapped = %d, want 2", res.NotificationURLsRewrapped)
	}
	for id, url := range map[string]string{"idn_early": early, "idn_late": late} {
		row, err := query.New(store.Reader()).NotificationURLOf(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if row.RootKekVersion != 2 {
			t.Fatalf("%s: root_kek_version = %d, want 2", id, row.RootKekVersion)
		}
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(row.UrlEnvelope), &env); err != nil {
			t.Fatal(err)
		}
		if _, err := envelope.Open(k1, env, envelope.NotificationURLContext(id)); err == nil {
			t.Fatalf("%s: the retired key still opens it", id)
		}
		if p, err := envelope.Open(k2, env, envelope.NotificationURLContext(id)); err != nil || string(p) != url {
			t.Fatalf("%s: under the new key = %v", id, err)
		}
		if _, err := envelope.Open(k2, env, envelope.NotificationURLContext("idn_other")); err == nil {
			t.Fatalf("%s: opens for another person", id)
		}
	}
	row, err := query.New(store.Reader()).NotificationURLOf(ctx, "idn_stale")
	if err != nil || row.RootKekVersion != 7 || row.UrlEnvelope != staleSealed {
		t.Fatalf("the stale row changed: %+v %v", row, err)
	}
}

// A notification URL that does not open under the active Root KEK fails the
// verify step: the installation stays in verifying, the error names the
// person, never the URL, and the rotation can still be aborted.
func TestRotationVerifyFailureNotificationURL(t *testing.T) {
	ctx := context.Background()
	store, k1, instID := openTestStore(t)
	w := testWriter(t, store)
	insertOrgWithValue(t, store, k1, 1, "org_ok", "org-ok")
	const topicURL = "https://push.example/private-topic-name"
	insertNotificationURL(t, store, "idn_bad", sealNotificationURL(t, envelope.GenerateKey(), "idn_bad", topicURL), 1)
	// Sealed for another person: does not open for this one either.
	insertNotificationURL(t, store, "idn_moved", sealNotificationURL(t, k1, "idn_elsewhere", topicURL), 1)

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
	if strings.Join(ve.NotificationURLIdentityIDs, ",") != "idn_bad,idn_moved" {
		t.Fatalf("NotificationURLIdentityIDs = %v", ve.NotificationURLIdentityIDs)
	}
	if !strings.Contains(err.Error(), "2 notification URL(s) did not open under Root KEK version 1") || strings.Contains(err.Error(), "private-topic") {
		t.Fatalf("error = %q", err)
	}
	inst, _ := query.New(store.Reader()).GetInstallation(ctx)
	if inst.KeyRotationState != "verifying" || inst.RootKekVersion != 1 {
		t.Fatalf("state=%q ver=%d, want verifying at 1", inst.KeyRotationState, inst.RootKekVersion)
	}
	if _, err := eng.Abort(ctx, nil); err != nil {
		t.Fatalf("Abort after verify failure: %v", err)
	}
}
