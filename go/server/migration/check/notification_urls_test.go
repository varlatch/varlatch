// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/migration/check"
)

// A person's notification URL is varlatchd's own class: an import writes
// none, and a target holding one has it opened under the Root KEK with the
// person's identity, counted; one sealed for another person fails at
// encryption-classes, naming its class and the identity, never the URL.
func TestNotificationURLsAreOpenedByTheClassesCheck(t *testing.T) {
	s := setUp(t)
	if !slices.Contains(check.TargetOnlyClassNames, envelope.PurposeNotificationURL) || slices.Contains(check.ClassNames, envelope.PurposeNotificationURL) {
		t.Errorf("%s is not a target-only class", envelope.PurposeNotificationURL)
	}
	db := openRO(t, s.db)
	var urls int
	var identity string
	err := db.QueryRow(`SELECT (SELECT count(*) FROM notification_urls), id FROM identities WHERE kind = 'human' ORDER BY id LIMIT 1`).Scan(&urls, &identity)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if urls != 0 {
		t.Fatalf("an import wrote %d notification URLs", urls)
	}
	const topicPath = "/topic-only-this-person-knows"
	seal := func(identityID string) string {
		e, err := envelope.Seal(s.source.RootKEK, []byte("https://push.example"+topicPath), envelope.NotificationURLContext(identityID))
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "'", "''")
	}
	insert := func(sealed string) string {
		return `INSERT INTO notification_urls (identity_id, url_envelope, root_kek_version, created_at, updated_at)
			VALUES ('` + identity + `', '` + sealed + `', 1, 1, 1)`
	}
	baseline := run(t, s, copyDB(t, s), s.runKey).Result(check.Classes)
	if !baseline.Passed {
		t.Fatalf("the import's classes: %+v", baseline)
	}

	sealed := copyDB(t, s)
	damage(t, sealed, insert(seal(identity)))
	got := run(t, s, sealed, s.runKey).Result(check.Classes)
	if !got.Passed || got.Checked != baseline.Checked+1 {
		t.Fatalf("a notification URL: passed %v, checked %d (baseline %d)", got.Passed, got.Checked, baseline.Checked)
	}

	other := copyDB(t, s)
	damage(t, other, insert(seal("idn_another")))
	rep := run(t, s, other, s.runKey)
	fs := failed(rep)[check.Classes]
	if len(fs) != 1 || fs[0].Class != envelope.PurposeNotificationURL || !strings.Contains(fs[0].What, "does not open") || !strings.Contains(fs[0].What, identity) {
		t.Fatalf("%+v\n%s", fs, rep.Text())
	}
	if strings.Contains(rep.Text(), topicPath) {
		t.Fatal("the report shows the URL")
	}
}
