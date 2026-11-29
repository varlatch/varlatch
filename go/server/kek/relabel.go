// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// RelabelEvent is the Security Audit Event recorded when an Organization's
// root_kek_version label is corrected (ADR-0066 Decision 1e, 1f).
const RelabelEvent = "installation.kek_version_relabelled"

// Relabelled records one Organization whose root_kek_version label was updated.
type Relabelled struct {
	OrganizationID string `json:"organizationId"`
	FromVersion    int64  `json:"fromVersion"`
	ToVersion      int64  `json:"toVersion"`
}

// RelabelResult summarizes a start-time or offline relabelling pass.
type RelabelResult struct {
	Checked    int          `json:"checked"`
	Skipped    int          `json:"skipped"`
	Relabelled []Relabelled `json:"relabelled"`
}

// UnopenableError is returned when one or more Organizations' wrapped KEKs
// cannot be opened under any loaded Root KEK (exit 78 at start).
type UnopenableError struct {
	OrganizationIDs []string
}

func (e *UnopenableError) Error() string {
	return fmt.Sprintf("cannot open Organization KEK for %d Organization(s) under any loaded Root KEK: %s. Check which Root KEK file is loaded and its version (`varlatchd admin kek verify`), and see the key rotation documentation.",
		len(e.OrganizationIDs), strings.Join(e.OrganizationIDs, ", "))
}

// Relabel runs ADR-0066 1e's relabelling check: every Organization with a live
// wrapped_org_kek is opened under the key its root_kek_version names; if that
// version is not loaded or does not open it, every loaded key in ring is tried.
// An Organization that opens under another loaded key is relabelled to that
// version with an installation.kek_version_relabelled audit event. Destroyed
// Organization KEKs are skipped. If any Organization opens under no loaded key,
// nothing is written and *UnopenableError is returned naming the Organization
// IDs (never key material).
func Relabel(ctx context.Context, store *storage.DB, ring *envelope.KeyRing) (RelabelResult, error) {
	orgs, err := query.New(store.Reader()).ListOrganizationsForKEK(ctx)
	if err != nil {
		return RelabelResult{}, err
	}
	res := RelabelResult{Relabelled: []Relabelled{}}
	loaded := ring.LoadedVersions()
	var toRelabel []Relabelled
	var unopenable []string

	for _, org := range orgs {
		if !org.WrappedOrgKek.Valid {
			res.Skipped++
			continue
		}
		res.Checked++
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(org.WrappedOrgKek.String), &env); err != nil {
			unopenable = append(unopenable, org.ID)
			continue
		}
		// Fast path: try the version the row names.
		if key, ok := ring.Key(org.RootKekVersion); ok {
			if plain, err := envelope.UnwrapOrgKEK(key, env, org.ID); err == nil {
				clear(plain)
				continue
			}
		}
		// Trial-open under every other loaded key.
		var matched int64
		for _, v := range loaded {
			if v == org.RootKekVersion {
				continue
			}
			key, ok := ring.Key(v)
			if !ok {
				continue
			}
			if plain, err := envelope.UnwrapOrgKEK(key, env, org.ID); err == nil {
				clear(plain)
				matched = v
				break
			}
		}
		if matched > 0 {
			toRelabel = append(toRelabel, Relabelled{
				OrganizationID: org.ID,
				FromVersion:    org.RootKekVersion,
				ToVersion:      matched,
			})
		} else {
			unopenable = append(unopenable, org.ID)
		}
	}

	if len(unopenable) > 0 {
		return res, &UnopenableError{OrganizationIDs: unopenable}
	}
	if len(toRelabel) == 0 {
		return res, nil
	}

	err = store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		res.Relabelled = res.Relabelled[:0]
		for _, item := range toRelabel {
			n, err := q.RelabelOrganizationKEKVersion(ctx, query.RelabelOrganizationKEKVersionParams{
				RootKekVersion:  item.ToVersion,
				ID:              item.OrganizationID,
				ExpectedVersion: item.FromVersion,
			})
			if err != nil {
				return err
			}
			if n == 0 {
				continue
			}
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type:     RelabelEvent,
				Decision: audit.Info,
				Metadata: jsvalue.Object{
					{Key: "organizationId", Value: item.OrganizationID},
					{Key: "fromVersion", Value: float64(item.FromVersion)},
					{Key: "toVersion", Value: float64(item.ToVersion)},
				},
			}); err != nil {
				return err
			}
			res.Relabelled = append(res.Relabelled, item)
		}
		return nil
	})
	return res, err
}
