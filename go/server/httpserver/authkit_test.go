// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
)

var parityBrowserSession = "ses_parity"

// testAuth is an installation in a temporary database, with one person
// (idn_parity) and its credentials by state: valid, revoked, expired,
// agent-run and browser, as the parity table names them.
type testAuth struct {
	svc    *auth.Service
	store  *storage.DB
	tokens map[string]string
}

// Cache only the empty schema. Close checkpoints the WAL before we read
// the file. Each fixture opens its own copy with the normal storage options
// and creates its own installation, credentials and clock-dependent rows.
var authSchema = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "httpserver-schema-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "varlatch.db")
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: path})
	if err != nil {
		return nil, err
	}
	_, err = db.Init(ctx, store, "test")
	if err := errors.Join(err, store.Close()); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
})

func newTestAuth(t *testing.T, pub *url.URL, now func() time.Time) *testAuth {
	t.Helper()
	ctx := context.Background()
	schema, err := authSchema()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "varlatch.db")
	if err := os.WriteFile(path, schema, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(ctx, storage.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ta := &testAuth{svc: auth.New(store, auth.Options{PublicURL: pub, Now: now, RootKEK: make([]byte, 32)}), store: store, tokens: map[string]string{}}
	err = store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: "inst_test", KekCanary: "{}"}); err != nil {
			return err
		}
		if err := q.InsertHumanIdentity(ctx, query.InsertHumanIdentityParams{ID: "idn_parity", Name: "Parity", InstallationAdmin: true, CreatedAt: 1}); err != nil {
			return err
		}
		n := now().UnixMicro()
		past := n - time.Hour.Microseconds()
		for state, in := range map[string]auth.Issue{
			"valid":     {IdentityID: "idn_parity", Kind: auth.KindCLI},
			"revoked":   {IdentityID: "idn_parity", Kind: auth.KindCLI},
			"expired":   {IdentityID: "idn_parity", Kind: auth.KindCLI, ExpiresAt: &past},
			"agent-run": {IdentityID: "idn_parity", Kind: auth.KindAgentRun},
			// A dashboard bearer of a session (any id: nothing references it).
			"browser": {IdentityID: "idn_parity", Kind: auth.KindBrowser, AuthSessionID: &parityBrowserSession},
		} {
			issued, err := auth.IssueCredential(ctx, tx, n, in)
			if err != nil {
				return err
			}
			ta.tokens[state] = issued.Token
			if state == "revoked" {
				if err := auth.RevokeCredential(ctx, tx, n, issued.CredentialID, "idn_parity", nil); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ta
}
