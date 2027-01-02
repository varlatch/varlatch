// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/orgs"
	"github.com/varlatch/varlatch/go/server/syncs"
)

// What Coolify calls an application is kept when a read made anyway names
// it, and shown beside the UUID: by Organization, for display only.

func (f *fakeCoolify) call(name string) {
	f.mu.Lock()
	f.name = name
	f.mu.Unlock()
}

func (wd *world) check(t *testing.T, in syncs.CredentialInput) {
	t.Helper()
	if _, _, err := wd.s.Check(context.Background(), syncs.Request{Principal: alice, RequestID: "req_n"}, wd.org, in,
		jsvalue.Object{{Key: "applicationUuid", Value: moveApp}}); err != nil {
		t.Fatal(err)
	}
}

// known is the one name the Organization has, "" for none.
func (wd *world) known(org string) string {
	wd.t.Helper()
	var name string
	if err := wd.store.Reader().QueryRow(`SELECT coalesce(max(name), '') FROM sync_destination_names WHERE organization_id = ?`, org).Scan(&name); err != nil {
		wd.t.Fatal(err)
	}
	return name
}

func TestAStoredConnectionsCheckKeepsTheName(t *testing.T) {
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	// A credential and an instance typed into the form prove nothing about
	// the Organization's own destination.
	f.call("typed")
	token := "coolify-other-token"
	wd.check(t, syncs.CredentialInput{Platform: "coolify", BaseIdentity: "https://coolify.example", Credential: &token})
	if n := wd.count(`SELECT count(*) FROM sync_destination_names`); n != 0 {
		t.Fatalf("%d names kept from a typed credential", n)
	}

	f.call("storefront")
	wd.check(t, syncs.CredentialInput{ConnectionID: connectionID})
	if got := wd.known(wd.org.ID); got != "storefront" {
		t.Fatalf("known as %q", got)
	}
	// Coolify's new name replaces it, and a name with nothing to see takes
	// the old one away: it is no longer the application's.
	f.call("shop")
	wd.check(t, syncs.CredentialInput{ConnectionID: connectionID})
	if got := wd.known(wd.org.ID); got != "shop" {
		t.Fatalf("known as %q after a rename", got)
	}
	f.call("\u3164")
	wd.check(t, syncs.CredentialInput{ConnectionID: connectionID})
	if got := wd.known(wd.org.ID); got != "" {
		t.Fatalf("still known as %q", got)
	}
}

// A listing names every application of the instance; one it names no
// better than by its UUID has none.
func TestAListingKeepsTheNames(t *testing.T) {
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	f.mu.Lock()
	f.apps = `[{"uuid":"app-a","name":"storefront","fqdn":"https://shop.example"},{"uuid":"app-b","name":"app-b"},{"uuid":"app-c"}]`
	f.mu.Unlock()
	list := func(in syncs.CredentialInput) {
		t.Helper()
		if _, _, err := wd.s.Destinations(context.Background(), syncs.Request{Principal: alice, RequestID: "req_l"}, wd.org, in); err != nil {
			t.Fatal(err)
		}
	}
	token := "coolify-other-token"
	list(syncs.CredentialInput{Platform: "coolify", BaseIdentity: "https://coolify.example", Credential: &token})
	if n := wd.count(`SELECT count(*) FROM sync_destination_names`); n != 0 {
		t.Fatalf("%d names kept from a typed credential", n)
	}
	list(syncs.CredentialInput{ConnectionID: connectionID})
	if n := wd.count(`SELECT count(*) FROM sync_destination_names WHERE name = 'storefront'`); n != 1 {
		t.Fatalf("the listed application is known %d times", n)
	}
	if n := wd.count(`SELECT count(*) FROM sync_destination_names`); n != 1 {
		t.Fatalf("%d names", n)
	}
}

// A repository is its own name, so nothing is kept for GitHub.
func TestNothingIsKeptForARepository(t *testing.T) {
	wd := newWorld(t)
	in := syncs.CredentialInput{ConnectionID: wd.connection("GitHub", "github_pat_names")}
	if _, _, err := wd.s.Destinations(context.Background(), syncs.Request{Principal: alice, RequestID: "req_g"}, wd.org, in); err != nil {
		t.Fatal(err)
	}
	if n := wd.count(`SELECT count(*) FROM sync_destination_names`); n != 0 {
		t.Fatalf("%d names", n)
	}
}

// The plan's own read names the application: on the move, on what the move
// leaves behind, and in what the approver reads, quoted and never without
// the UUID that is approved.
func TestAMoveItsApprovalAndItsTargetSayTheName(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	ctx := context.Background()
	const name = `shop" (app-uuid-9`
	f.call(name)
	out, err := wd.plan("alice", connectionID)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := out.Get("applicationName"); v != name {
		t.Fatalf("the plan is of %v", v)
	}
	id, _ := out.Get("id")
	moveID := id.(string)

	approval := wd.askHandover(t, aliceBrowser, moveID)
	var summary string
	if err := wd.store.Reader().QueryRow(`SELECT summary FROM approval_intents WHERE id = ?`, approval).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	parsed, err := jsvalue.Parse([]byte(summary))
	if err != nil {
		t.Fatal(err)
	}
	title, _ := parsed.(jsvalue.Object).Get("title")
	if want := `Move Coolify application "shop\" (app-uuid-9" (` + moveApp + `) into Web`; title != want {
		t.Fatalf("title %v, want %s", title, want)
	}
	if !strings.Contains(summary, "keeps sending this environment's values to "+moveApp+" through ") {
		t.Fatalf("summary %s", summary)
	}

	// A rename between the approval and the handover changes no authority:
	// the approval is of the UUID.
	f.call("storefront")
	wd.check(t, syncs.CredentialInput{ConnectionID: connectionID})
	if _, err := wd.handover(aliceBrowser, moveID, &approval); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMicro()
	moves, _, err := syncs.ListMoves(ctx, wd.store.Reader(), wd.org.ID, moveProject, now, syncs.MovePage{Limit: 10}, syncs.MoveVisibility{Tiers: map[string]bool{"production": true}})
	if err != nil || len(moves) != 1 || moves[0].Name != "storefront" {
		t.Fatalf("the list: %+v, %v", moves, err)
	}
	c, err := syncs.GetWithTargets(ctx, wd.store.Reader(), wd.org.ID, connectionID, now)
	if text := string(jsvalue.Stringify(c)); err != nil || !strings.Contains(text, `"destinationName":"storefront"`) {
		t.Fatalf("the Target: %s, %v", text, err)
	}
}

// An allowance carries the name once it is known, and is as it was before.
func TestAnAllowanceSaysTheName(t *testing.T) {
	wd, f, connectionID := newAllowanceWorld(t)
	read := func() any {
		t.Helper()
		items, err := syncs.ListAllowances(context.Background(), wd.store.Reader(), wd.org.ID, moveProject, "", time.Now().UnixMicro(), true)
		if err != nil || len(items) != 1 {
			t.Fatalf("%v, %v", items, err)
		}
		v, _ := items[0].(jsvalue.Object).Get("applicationName")
		return v
	}
	wd.allow(t, allowanceInput(connectionID, "moved", "production"))
	if v := read(); v != nil {
		t.Fatalf("named %v before it was read", v)
	}
	// Another Organization that uses the same instance knows the same
	// application by its own reads: its name is not this one's.
	f.call("storefront")
	wd.check(t, syncs.CredentialInput{ConnectionID: connectionID})
	other, err := orgs.Create(context.Background(), wd.w, envelope.GenerateKey(), "idn_a", "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	wd.exec(`INSERT INTO sync_destination_names SELECT ?, canonical_destination, 'theirs', seen_at + 1 FROM sync_destination_names`, other.ID)
	if v := read(); v != "storefront" {
		t.Fatalf("named %v", v)
	}
	wd.exec(`DELETE FROM sync_destination_names WHERE organization_id = ?`, wd.org.ID)
	if v := read(); v != nil {
		t.Fatalf("named %v by another Organization", v)
	}
}
