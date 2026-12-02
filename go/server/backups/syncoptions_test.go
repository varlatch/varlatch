// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"testing"

	"github.com/varlatch/varlatch/go/server/orgs"
	"github.com/varlatch/varlatch/go/server/write"
)

// A restore brings a Coolify application Target back with its stored
// destination as it was, runtimeOnly and buildOnly included, so a repair
// after the restore recreates a deleted row with the flags it had.
func TestRestoreKeepsATargetsExposureOptions(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	w := &write.Writer{Store: f.store, Gates: write.NewGates()}
	f.exec(t, `INSERT INTO identities (id, kind, name) VALUES ('idn_a', 'human', 'Alice')`)
	org, err := orgs.Create(ctx, w, f.rootKEK, "idn_a", "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	const destination = `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL","applicationUuid":"app-1"}`
	f.exec(t, `INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES ('prj_a', ?, 'api', 'API', 'managed')`, org.ID)
	f.exec(t, `INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_a', 'prj_a', 'prod', 'shared', 'production')`)
	f.exec(t, `INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope, created_by) VALUES ('pcn_a', ?, 'coolify', 'https://coolify.example', 'Coolify', '{}', 'idn_a')`, org.ID)
	f.exec(t, `INSERT INTO sync_targets (id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping, created_by)
	  VALUES ('snt_a', ?, 'prj_a', 'env_a', 'pcn_a', ?, '["coolify","https://coolify.example","app-1"]', '{"kind":"wildcard"}', 'idn_a')`, org.ID, destination)

	res, err := f.service(nil).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.target(t)
	if _, err := Restore(ctx, cfg, res.Path, f.bekOf(t), f.rootKEK, nil); err != nil {
		t.Fatal(err)
	}
	if got := queryOne(t, cfg.DatabasePath(), `SELECT destination FROM sync_targets WHERE id = 'snt_a'`); got != destination {
		t.Fatalf("the destination came back as %s", got)
	}
}
