// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/orgs"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// stored is a webhook's row as it rests: url and url_envelope.
func (wd *world) stored(id string) (string, sql.NullString) {
	wd.t.Helper()
	var url string
	var sealed sql.NullString
	if err := wd.store.Reader().QueryRowContext(context.Background(), `SELECT url, url_envelope FROM webhooks WHERE id = ?`, id).Scan(&url, &sealed); err != nil {
		wd.t.Fatal(err)
	}
	return url, sealed
}

// opened is a webhook's url_envelope opened under its Organization's KEK.
func (wd *world) opened(id string) string {
	wd.t.Helper()
	var org string
	var sealed sql.NullString
	if err := wd.store.Reader().QueryRowContext(context.Background(), `SELECT organization_id, url_envelope FROM webhooks WHERE id = ?`, id).Scan(&org, &sealed); err != nil {
		wd.t.Fatal(err)
	}
	if !sealed.Valid {
		wd.t.Fatalf("webhook %s has no URL envelope", id)
	}
	urls := NewURLs(wd.s.RootKEK, wd.store.Reader())
	defer urls.Close()
	url, err := urls.Envelope(context.Background(), org, id, sealed.String)
	if err != nil {
		wd.t.Fatal(err)
	}
	return url
}

// raw inserts webhooks as an older release, an import or a restore leaves
// them: url only.
func (wd *world) raw(org string, n int, prefix string) []string {
	wd.t.Helper()
	var ids []string
	for i := range n {
		id := fmt.Sprintf("whk_%s%04d", prefix, i)
		wd.exec(`INSERT INTO webhooks (id, organization_id, url, secret_envelope, cursor_occurred_at) VALUES (?, ?, ?, '{}', 1)`,
			id, org, fmt.Sprintf("https://hooks.example.test/%s/%d?token=t%d", prefix, i, i))
		ids = append(ids, id)
	}
	return ids
}

// A URL envelope opens to the URL under its own Organization and webhook,
// and as nothing else: not as the webhook's signing secret, not as another
// webhook's URL.
func TestURLEnvelopeRoundTrip(t *testing.T) {
	kek := envelope.GenerateKey()
	const url = "https://hooks.example.test/a?token=secret-part"
	sealed, err := SealURL(kek, "org_a", "whk_a", url)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "secret-part") || strings.Contains(sealed, "hooks.example.test") {
		t.Fatalf("the envelope shows the URL: %s", sealed)
	}
	if got, err := OpenURL(kek, "org_a", "whk_a", sealed); err != nil || got != url {
		t.Fatalf("%q, %v", got, err)
	}
	for _, c := range []struct {
		kek     []byte
		org, id string
	}{
		{envelope.GenerateKey(), "org_a", "whk_a"}, {kek, "org_b", "whk_a"}, {kek, "org_a", "whk_b"},
	} {
		if _, err := OpenURL(c.kek, c.org, c.id, sealed); err == nil {
			t.Errorf("opened under %s %s", c.org, c.id)
		}
	}
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(sealed), &env); err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.Open(kek, env, envelope.WebhookSecretContext("org_a", "whk_a")); err == nil {
		t.Error("a URL envelope opened as the signing secret")
	}
	if _, err := OpenURL(kek, "org_a", "whk_a", "not an envelope"); err == nil {
		t.Error("opened text that is no envelope")
	}
}

// Create and Update write both forms: url, which the release before reads
// after a rollback, and the envelope of the same URL.
func TestWritersKeepBothForms(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	created := wd.create("http://127.0.0.1:9/a?token=one")
	id := created.Webhook.ID
	if url, sealed := wd.stored(id); url != "http://127.0.0.1:9/a?token=one" || !sealed.Valid || wd.opened(id) != url {
		t.Fatalf("created: %q %v", url, sealed.Valid)
	}
	next := "http://127.0.0.1:9/b?token=two"
	if _, _, err := wd.s.Update(context.Background(), Request{Principal: alice()}, wd.org.ID, id, Patch{ExpectedVersion: 1, URL: &next}); err != nil {
		t.Fatal(err)
	}
	url, before := wd.stored(id)
	if url != next || wd.opened(id) != next {
		t.Fatalf("updated: %q, envelope %q", url, wd.opened(id))
	}
	// A change of the filter alone writes the envelope again, of the same URL.
	if _, _, err := wd.s.Update(context.Background(), Request{Principal: alice()}, wd.org.ID, id, Patch{ExpectedVersion: 2, SetEventTypes: true, EventTypes: []string{"project.created"}}); err != nil {
		t.Fatal(err)
	}
	if url, after := wd.stored(id); url != next || after == before || wd.opened(id) != next {
		t.Fatalf("filter changed: %q, envelope %q", url, wd.opened(id))
	}
}

// previousUpdate is how the release before changes a webhook's URL: url
// only, the version bumped.
const previousUpdate = `UPDATE webhooks SET url = ?, version = version + 1 WHERE id = ?`

// The reader rule (URLOf), for every reader: the list, the read an update
// starts from (and its audit event's redaction), delivery. An envelope of
// another URL than url is one an older release left behind when it
// changed url after a rollback: url, the newer value, is read, and an
// update writes it, sealed again, never the envelope's. No envelope: url.
// An envelope that does not open fails the read.
func TestTheReaderRule(t *testing.T) {
	rc := newReceiver(t)
	wd := newWorld(t, "127.0.0.1/32:*")
	hook := wd.create(rc.url("/sealed?token=abc"))
	id := hook.Webhook.ID
	_, sealedBefore := wd.stored(id)
	// The release before, rolled back to, changes url only.
	wd.exec(previousUpdate, rc.url("/newer?token=new"), id)
	list := func() string {
		t.Helper()
		items, err := List(context.Background(), wd.store.Reader(), wd.s.RootKEK, wd.org.ID)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := items[0].(jsvalue.Object).Get("url")
		return v.(string)
	}
	if got := list(); got != rc.url("/newer?token=new") {
		t.Fatalf("list: %q", got)
	}
	if w, err := read(context.Background(), wd.store.Reader(), wd.s.RootKEK, wd.org.ID, id); err != nil || w.URL != rc.url("/newer?token=new") {
		t.Fatalf("read: %+v %v", w, err)
	}
	wd.event("project.created", nil)
	wd.deliver()
	if got := rc.requests(); len(got) != 1 || got[0].target != "/newer?token=new" {
		t.Fatalf("delivered to %+v", got)
	}
	if _, after := wd.stored(id); after != sealedBefore {
		t.Fatal("a reader wrote the envelope")
	}
	// A change of the filter alone keeps url's URL, and seals it: never
	// the stale envelope's URL written back over the newer one.
	if _, _, err := wd.s.Update(context.Background(), Request{Principal: alice()}, wd.org.ID, id, Patch{ExpectedVersion: 2, SetEventTypes: true, EventTypes: []string{"project.created"}}); err != nil {
		t.Fatal(err)
	}
	if url, _ := wd.stored(id); url != rc.url("/newer?token=new") || wd.opened(id) != url {
		t.Fatalf("filter changed: url %q, envelope %q", url, wd.opened(id))
	}
	// Stale again; a change of the URL: oldUrl is url's, redacted.
	wd.exec(previousUpdate, rc.url("/newest?token=newest"), id)
	next := rc.url("/next?token=def")
	if _, _, err := wd.s.Update(context.Background(), Request{Principal: alice()}, wd.org.ID, id, Patch{ExpectedVersion: 4, URL: &next}); err != nil {
		t.Fatal(err)
	}
	var md string
	if err := wd.store.Reader().QueryRow(`SELECT metadata FROM audit_events WHERE event_type = 'webhook.updated' ORDER BY event_order DESC LIMIT 1`).Scan(&md); err != nil {
		t.Fatal(err)
	}
	if want := audit.RedactWebhookURL(rc.url("/newest?token=newest")); !strings.Contains(md, `"oldUrl":"`+want+`"`) {
		t.Fatalf("webhook.updated metadata %s, want oldUrl %s", md, want)
	}
	if url, _ := wd.stored(id); url != next || wd.opened(id) != next {
		t.Fatalf("URL changed: url %q, envelope %q", url, wd.opened(id))
	}
	// Stale once more: the full seal pass seals url again.
	wd.exec(previousUpdate, rc.url("/rolled?token=r"), id)
	if n, err := SealURLs(context.Background(), wd.s.Writer, wd.s.RootKEK); n != 1 || err != nil {
		t.Fatalf("seal pass: %d %v", n, err)
	}
	if wd.opened(id) != rc.url("/rolled?token=r") {
		t.Fatalf("not sealed again: %q", wd.opened(id))
	}
	// url blanked (the next release, rolled back from): the envelope's
	// URL, and the seal pass leaves it.
	wd.exec(`UPDATE webhooks SET url = '' WHERE id = ?`, id)
	_, sealedNow := wd.stored(id)
	if got := list(); got != rc.url("/rolled?token=r") {
		t.Fatalf("list with url blanked: %q", got)
	}
	if n, err := SealURLs(context.Background(), wd.s.Writer, wd.s.RootKEK); n != 0 || err != nil {
		t.Fatalf("seal pass with url blanked: %d %v", n, err)
	}
	if _, after := wd.stored(id); after != sealedNow {
		t.Fatal("an envelope was sealed from a blank url")
	}
	// No envelope: url.
	wd.exec(`UPDATE webhooks SET url_envelope = NULL, url = ? WHERE id = ?`, rc.url("/plain"), id)
	if got := list(); got != rc.url("/plain") {
		t.Fatalf("list without an envelope: %q", got)
	}
	// An envelope that does not open is no reason to read url.
	wd.exec(`UPDATE webhooks SET url_envelope = '{"formatVersion":1}' WHERE id = ?`, id)
	if _, err := List(context.Background(), wd.store.Reader(), wd.s.RootKEK, wd.org.ID); err == nil {
		t.Fatal("listed a webhook whose envelope does not open")
	}
	if _, err := read(context.Background(), wd.store.Reader(), wd.s.RootKEK, wd.org.ID, id); err == nil {
		t.Fatal("read a webhook whose envelope does not open")
	}
	wd.event("project.created", nil)
	wd.deliver()
	if got := rc.requests(); len(got) != 1 {
		t.Fatalf("delivered past an envelope that does not open: %+v", got)
	}
	stale := rc.url("/x")
	if _, _, err := wd.s.Update(context.Background(), Request{Principal: alice()}, wd.org.ID, id, Patch{ExpectedVersion: 6, URL: &stale}); err == nil {
		t.Fatal("updated a webhook whose envelope does not open")
	}
}

// SealURLs seals every row without an envelope (revoked ones included) and
// every envelope of a URL url no longer holds, leaves a webhook whose
// Organization's KEK was destroyed and an envelope that does not open; a
// second pass writes nothing.
func TestSealURLs(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	ctx := context.Background()
	fresh := wd.raw(wd.org.ID, 3, "a")
	wd.exec(`UPDATE webhooks SET revoked_at = 1 WHERE id = ?`, fresh[2])
	current := wd.create("http://127.0.0.1:9/current").Webhook.ID
	changed := wd.create("http://127.0.0.1:9/before").Webhook.ID
	// An older release changed the URL after a rollback.
	wd.exec(`UPDATE webhooks SET url = 'http://127.0.0.1:9/after' WHERE id = ?`, changed)
	broken := wd.create("http://127.0.0.1:9/broken").Webhook.ID
	wd.exec(`UPDATE webhooks SET url_envelope = '{"formatVersion":1}' WHERE id = ?`, broken)
	gone, err := orgs.Create(ctx, wd.s.Writer, wd.s.RootKEK, "idn_a", "gone", "Gone")
	if err != nil {
		t.Fatal(err)
	}
	deleted := wd.raw(gone.ID, 1, "g")[0]
	wd.exec(`UPDATE organizations SET deleted_at = 1, wrapped_org_kek = NULL, org_kek_destroyed_at = 1 WHERE id = ?`, gone.ID)
	_, currentBefore := wd.stored(current)

	n, err := SealURLs(ctx, wd.s.Writer, wd.s.RootKEK)
	if n != 4 || err == nil || !strings.Contains(err.Error(), broken) {
		t.Fatalf("first pass: %d, %v", n, err)
	}
	for _, id := range append(fresh, changed) {
		url, _ := wd.stored(id)
		if got := wd.opened(id); got != url {
			t.Errorf("%s: sealed %q, url %q", id, got, url)
		}
	}
	if _, after := wd.stored(current); after != currentBefore {
		t.Error("an envelope that holds url was sealed again")
	}
	if _, s := wd.stored(broken); s.String != `{"formatVersion":1}` {
		t.Errorf("an envelope that does not open was replaced: %q", s.String)
	}
	if _, s := wd.stored(deleted); s.Valid {
		t.Error("a webhook of a deleted Organization was sealed")
	}

	// Idempotent: nothing is written again.
	wd.exec(`UPDATE webhooks SET url_envelope = NULL WHERE id = ?`, broken)
	if n, err := SealURLs(ctx, wd.s.Writer, wd.s.RootKEK); n != 1 || err != nil {
		t.Fatalf("second pass: %d, %v", n, err)
	}
	before := map[string]string{}
	for _, id := range append(fresh, changed, current, broken) {
		_, s := wd.stored(id)
		before[id] = s.String
	}
	if n, err := SealURLs(ctx, wd.s.Writer, wd.s.RootKEK); n != 0 || err != nil {
		t.Fatalf("third pass: %d, %v", n, err)
	}
	for id, s := range before {
		if _, after := wd.stored(id); after.String != s {
			t.Errorf("%s was written again", id)
		}
	}
}

// A pass cut short after its first batch keeps what it sealed; the next
// seals the rest and no more; the one after, nothing.
func TestSealURLsCutShort(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	ctx := context.Background()
	ids := wd.raw(wd.org.ID, sealBatch*2+50, "c")
	stop := errors.New("killed")
	afterSealBatch = func(int) error { return stop }
	n, err := SealURLs(ctx, wd.s.Writer, wd.s.RootKEK)
	afterSealBatch = nil
	if n != sealBatch || !errors.Is(err, stop) {
		t.Fatalf("cut short: %d, %v", n, err)
	}
	if got := wd.count(`SELECT count(*) FROM webhooks WHERE url_envelope IS NOT NULL`); got != sealBatch {
		t.Fatalf("%d sealed after the first batch", got)
	}
	var batches []int
	afterSealBatch = func(n int) error { batches = append(batches, n); return nil }
	t.Cleanup(func() { afterSealBatch = nil })
	if n, err := SealURLs(ctx, wd.s.Writer, wd.s.RootKEK); n != len(ids)-sealBatch || err != nil {
		t.Fatalf("the next pass: %d, %v", n, err)
	}
	if fmt.Sprint(batches) != fmt.Sprint([]int{sealBatch, 50}) {
		t.Errorf("batches written %v", batches)
	}
	for _, id := range ids {
		if url, _ := wd.stored(id); wd.opened(id) != url {
			t.Fatalf("%s holds another URL", id)
		}
	}
	batches = nil
	if n, err := SealURLs(ctx, wd.s.Writer, wd.s.RootKEK); n != 0 || err != nil || batches != nil {
		t.Fatalf("a pass with nothing to do: %d, %v, %v", n, err, batches)
	}
}

// The pass's write never replaces what changed after it read: another URL,
// or another envelope.
func TestSealURLsWritesOnlyWhatItRead(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	id := wd.raw(wd.org.ID, 1, "w")[0]
	url, _ := wd.stored(id)
	seal := func(url, seen string) int64 {
		t.Helper()
		var n int64
		err := wd.store.Write(context.Background(), func(tx *storage.Tx) error {
			var err error
			n, err = query.New(tx).SealWebhookURL(context.Background(), query.SealWebhookURLParams{
				UrlEnvelope: sql.NullString{String: `{"x":1}`, Valid: true}, ID: id, Url: url, Seen: sql.NullString{String: seen, Valid: true}})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if seal("https://other.example.test/", "") != 0 || seal(url, `{"y":1}`) != 0 {
		t.Fatal("written over a change")
	}
	if seal(url, "") != 1 || seal(url, "") != 0 || seal(url, `{"x":1}`) != 1 {
		t.Fatal("the write the pass read for was not made")
	}
}

// The delivery loop's pass seals first: the one at start, and every later
// one after a restore or a migration brought rows in.
func TestTheLoopsPassSeals(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	id := wd.raw(wd.org.ID, 1, "p")[0]
	wd.s.pass(context.Background(), nil)
	if url, _ := wd.stored(id); wd.opened(id) != url {
		t.Fatal("the pass did not seal")
	}
}

// clock is a settable time for the Service (sealPass's schedule).
type clock struct{ at time.Time }

func (c *clock) now() time.Time          { return c.at }
func (c *clock) advance(d time.Duration) { c.at = c.at.Add(d) }
func (wd *world) envelopeText(id string) string {
	wd.t.Helper()
	_, s := wd.stored(id)
	return s.String
}

// The loop's seal pass is full on the first pass and then once every
// FullCompareInterval: the passes between seal only the rows with no
// envelope and open none, so a stale envelope waits for the next full
// pass (harmless meanwhile: url is what is read). A full pass that meets
// an envelope that does not open still completes: it is not due again
// before the interval.
func TestTheSealPassIsFastBetweenFullCompares(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	wd.s.Now = c.now
	ctx := context.Background()
	stale := wd.create("http://127.0.0.1:9/a").Webhook.ID
	broken := wd.create("http://127.0.0.1:9/b").Webhook.ID
	wd.exec(`UPDATE webhooks SET url_envelope = '{"formatVersion":1}' WHERE id = ?`, broken)
	first := wd.raw(wd.org.ID, 1, "f")[0]
	wd.s.sealPass(ctx)
	if url, _ := wd.stored(first); wd.opened(first) != url {
		t.Fatal("the first pass did not seal")
	}
	if !wd.s.lastFull.Equal(c.at) {
		t.Fatalf("the first pass was not full, or did not complete: %v", wd.s.lastFull)
	}

	// Stale, and a new row: a fast pass seals the new row only.
	wd.exec(previousUpdate, "http://127.0.0.1:9/a2", stale)
	before := wd.envelopeText(stale)
	added := wd.raw(wd.org.ID, 1, "n")[0]
	c.advance(time.Minute)
	wd.s.sealPass(ctx)
	if url, _ := wd.stored(added); wd.opened(added) != url {
		t.Fatal("a fast pass did not seal a row with no envelope")
	}
	if wd.envelopeText(stale) != before || wd.opened(stale) != "http://127.0.0.1:9/a" {
		t.Fatal("a fast pass compared an envelope")
	}
	// The fast pass reads only the rows with no envelope.
	if n := wd.count(`SELECT count(*) FROM webhooks WHERE url_envelope IS NULL`); n != 0 {
		t.Fatalf("%d rows unsealed", n)
	}
	c.advance(FullCompareInterval - time.Minute - time.Second)
	wd.s.sealPass(ctx)
	if wd.envelopeText(stale) != before {
		t.Fatal("a pass before the interval was full")
	}

	// The interval is up: the full pass seals the stale envelope again.
	c.advance(time.Second)
	wd.s.sealPass(ctx)
	if url, _ := wd.stored(stale); wd.opened(stale) != url || url != "http://127.0.0.1:9/a2" {
		t.Fatalf("the full pass did not seal url again: %q", wd.opened(stale))
	}
	if !wd.s.lastFull.Equal(c.at) {
		t.Fatal("the full pass was not recorded")
	}
	if wd.envelopeText(broken) != `{"formatVersion":1}` {
		t.Fatal("an envelope that does not open was replaced")
	}
}

// A URL that cannot be read is logged when its trouble starts and when it
// changes kind, by the seal pass or by delivery alike, and once when it
// reads again: never on every pass.
func TestURLTroubleIsLoggedOncePerChange(t *testing.T) {
	rc := newReceiver(t)
	wd := newWorld(t, "127.0.0.1/32:*")
	var buf strings.Builder
	var mu sync.Mutex
	wd.s.Log = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil))
	lines := func(what string) int {
		mu.Lock()
		defer mu.Unlock()
		return strings.Count(buf.String(), what)
	}
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	wd.s.Now = c.now
	ctx := context.Background()
	id := wd.create(rc.url("/a")).Webhook.ID
	wd.exec(`UPDATE webhooks SET url_envelope = '{"formatVersion":1}' WHERE id = ?`, id)
	for range 3 {
		wd.event("project.created", nil)
		wd.s.pass(ctx, nil)
		c.advance(FullCompareInterval)
	}
	const trouble, again = "cannot read a webhook URL", "a webhook URL reads again"
	if n := lines(trouble); n != 1 || !strings.Contains(buf.String(), "kind="+DoesNotOpen) {
		t.Fatalf("%d lines for one trouble:\n%s", n, buf.String())
	}
	if lines("webhook delivery failed") != 0 || len(rc.requests()) != 0 {
		t.Fatalf("delivery logged or delivered:\n%s", buf.String())
	}
	// Another kind: logged once more.
	wd.exec(`UPDATE webhooks SET url_envelope = '[1]' WHERE id = ?`, id)
	for range 2 {
		wd.s.pass(ctx, nil)
		c.advance(FullCompareInterval)
	}
	if n := lines(trouble); n != 2 || !strings.Contains(buf.String(), "kind="+NotAnEnvelope) {
		t.Fatalf("%d lines after the kind changed:\n%s", n, buf.String())
	}
	// Fixed (the envelope cleared, then sealed by the next pass): once.
	wd.exec(`UPDATE webhooks SET url_envelope = NULL WHERE id = ?`, id)
	for range 3 {
		wd.s.pass(ctx, nil)
		c.advance(time.Minute)
	}
	if lines(again) != 1 || lines(trouble) != 2 || len(rc.requests()) == 0 {
		t.Fatalf("after the fix:\n%s", buf.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The outbound check reads a webhook's URL as every reader does
// (URLReader): url by the reader rule, under the Organization's KEK; with
// no reader, a row with an envelope is an error, never read by url alone;
// an envelope that does not open fails the check.
func TestTheOutboundCheckReadsByTheReaderRule(t *testing.T) {
	wd := newWorld(t, "127.0.0.1/32:*")
	ctx := context.Background()
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	id := wd.create("http://127.0.0.1:9/x?token=one").Webhook.ID
	plain := wd.raw(wd.org.ID, 1, "o")[0]
	wd.exec(`UPDATE webhooks SET url = 'http://127.0.0.2:9/p' WHERE id = ?`, plain)
	hosts := func(r outbound.Report) map[string]string {
		out := map[string]string{}
		for _, d := range r.Destinations {
			out[d.ID] = d.Host
		}
		return out
	}
	policy := outbound.New(nil, outbound.Options{})
	t.Cleanup(policy.Close)
	r, err := policy.RunAdminCheck(ctx, wd.store.Reader(), URLReader(wd.s.RootKEK), "", now)
	if err != nil {
		t.Fatal(err)
	}
	if h := hosts(r); h[id] != "127.0.0.1" || h[plain] != "127.0.0.2" {
		t.Fatalf("check: %v", h)
	}
	// Stale: url's host, as every reader.
	wd.exec(previousUpdate, "http://127.0.0.3:9/y", id)
	if r, err = policy.RunCheck(ctx, wd.store.Reader(), URLReader(wd.s.RootKEK), "", now); err != nil || hosts(r)[id] != "127.0.0.3" {
		t.Fatalf("stale: %v %v", hosts(r), err)
	}
	// No reader: an envelope is an error; rows with none still read.
	if _, err := policy.RunCheck(ctx, wd.store.Reader(), nil, "", now); err == nil || !strings.Contains(err.Error(), "Root KEK") {
		t.Fatalf("no reader: %v", err)
	}
	wd.exec(`UPDATE webhooks SET revoked_at = 1 WHERE id = ?`, id)
	if r, err := policy.RunCheck(ctx, wd.store.Reader(), nil, "", now); err != nil || hosts(r)[plain] != "127.0.0.2" {
		t.Fatalf("no reader, no envelope: %v %v", hosts(r), err)
	}
	wd.exec(`UPDATE webhooks SET revoked_at = NULL, url_envelope = '{"formatVersion":1}' WHERE id = ?`, id)
	if _, err := policy.SharedCheck(ctx, wd.store.Reader(), URLReader(wd.s.RootKEK), "", now); err == nil || !strings.Contains(err.Error(), id) {
		t.Fatalf("an envelope that does not open: %v", err)
	}
}
