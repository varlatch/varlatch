// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/api/openapicheck"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/replication"
)

func TestInstallationReplicationEndpoint(t *testing.T) {
	const path = "/v1/installation/replication"
	var live *replication.Status
	s, _, _, _, ta := newTestServerAuth(t, func(o *Options) {
		o.Replication = func() *replication.Status { return live }
	})
	if !slices.Contains(metaCapabilities(t, s), "installation.replication") {
		t.Fatal("replication capability missing")
	}
	if w := do(s, http.MethodGet, path, "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous response: %d %s", w.Code, w.Body)
	}
	ctx := t.Context()
	var member string
	if err := ta.store.Write(ctx, func(tx *storage.Tx) error {
		if err := query.New(tx).InsertHumanIdentity(ctx, query.InsertHumanIdentityParams{ID: "idn_member", Name: "Member", CreatedAt: 1}); err != nil {
			return err
		}
		issued, err := auth.IssueCredential(ctx, tx, 1, auth.Issue{IdentityID: "idn_member", Kind: auth.KindCLI})
		member = issued.Token
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := do(s, http.MethodGet, path, "", map[string]string{"Authorization": "Bearer " + member}); w.Code != http.StatusForbidden {
		t.Fatalf("member response: %d %s", w.Code, w.Body)
	}

	admin := map[string]string{"Authorization": "Bearer " + ta.tokens["valid"]}
	read := func() (api.InstallationReplication, string) {
		t.Helper()
		w := do(s, http.MethodGet, path, "", admin)
		if w.Code != http.StatusOK {
			t.Fatalf("admin response: %d %s", w.Code, w.Body)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		openapicheck.Recorder{T: t}.Exchange(req, nil, w)
		var got api.InstallationReplication
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got, w.Body.String()
	}
	off, _ := read()
	if off.Enabled || off.Capture != "off" || off.Shipping != "stopped" || off.Degraded == nil || off.SelfCheck != nil {
		t.Fatalf("off status: %+v", off)
	}
	token := "vlrc_" + strings.Repeat("x", 43)
	const querySecret = "https://objects.example/replica?signature=storage-secret"
	live = &replication.Status{
		Enabled: true, Capture: "on", Shipping: "paused", Reason: replication.ReasonCredentialRevoked,
		ReasonText: token, LastRecordedAt: "2026-12-09T12:00:00Z", ChainAgeSec: 720, LagSec: 601, Broken: true,
		SpoolObjects: 4, SpoolBytes: 8192, SpoolOldestAgeSec: 12,
		CredentialAdvisory: querySecret, Degraded: []string{"credential", "self_check_failed"}, BillingWarning: token, CutoffAt: querySecret,
		SelfCheck: &replication.SelfCheckStatus{Status: "failed", LastAt: "2026-12-09T12:00:00Z", Reason: querySecret},
	}
	got, body := read()
	if !got.Enabled || got.Capture != "on" || got.Shipping != "paused" || got.Reason == nil || *got.Reason != replication.ReasonCredentialRevoked ||
		got.LastRecordedAt == nil || got.ChainAgeSec != 720 || got.LagSec != 601 || !got.Broken ||
		got.SpoolObjects != 4 || got.SpoolBytes != 8192 || got.SpoolOldestAgeSec != 12 || !got.CredentialNeedsPersistence ||
		got.SelfCheck == nil || got.SelfCheck.Status != "failed" || got.SelfCheck.LastAt == nil {
		t.Fatalf("live status: %+v", got)
	}
	if strings.Contains(body, token) || strings.Contains(body, "storage-secret") {
		t.Fatal("credential or presigned URL in replica health response")
	}
}
