// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"context"
	"encoding/json"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/security"
)

// What a platform calls a destination, by its canonical identity: kept when
// a read made for another reason (an access check, a listing, a move) names
// it, so an integration shows the application's name and not only its UUID.
// For display alone: nothing is decided or bound by a name.

// rememberNames keeps what a read answered for each destination: its name,
// or none ("") for one that had a name before and now has none to show, so
// an old name never outlives the read that disproved it.
func rememberNames(ctx context.Context, tx *storage.Tx, organizationID string, names map[string]string, now int64) error {
	named, nameless := map[string]string{}, []string{}
	for destination, name := range names {
		if name == "" {
			nameless = append(nameless, destination)
		} else {
			named[destination] = name
		}
	}
	if len(nameless) > 0 {
		list, err := json.Marshal(nameless)
		if err != nil {
			return err
		}
		if err := query.New(tx).ForgetDestinationNames(ctx, query.ForgetDestinationNamesParams{OrganizationID: organizationID, Destinations: string(list)}); err != nil {
			return err
		}
	}
	if len(named) == 0 {
		return nil
	}
	text, err := json.Marshal(named)
	if err != nil {
		return err
	}
	return query.New(tx).RememberDestinationNames(ctx, query.RememberDestinationNamesParams{OrganizationID: organizationID, Now: now, Names: string(text)})
}

// destinationNames is what the Organization knows each destination as; one
// without a known name is absent.
func destinationNames(ctx context.Context, db query.DBTX, organizationID string, destinations []string) (map[string]string, error) {
	out := map[string]string{}
	if len(destinations) == 0 {
		return out, nil
	}
	list, err := json.Marshal(destinations)
	if err != nil {
		return nil, err
	}
	rows, err := query.New(db).DestinationNames(ctx, query.DestinationNamesParams{OrganizationID: organizationID, Destinations: string(list)})
	for _, r := range rows {
		out[r.CanonicalDestination] = r.Name
	}
	return out, err
}

func destinationName(ctx context.Context, db query.DBTX, organizationID, destination string) (string, error) {
	names, err := destinationNames(ctx, db, organizationID, []string{destination})
	return names[destination], err
}

// withName is an answer with the name under key, or as it is when none is
// known.
func withName(o jsvalue.Object, key, name string) jsvalue.Object {
	if name == "" {
		return o
	}
	return append(o, jsvalue.Member{Key: key, Value: name})
}

// namedDestination is a destination as an approver reads it: its id, which
// is what is approved, after the name it is known by, quoted.
func namedDestination(name, id string) string {
	if name == "" {
		return id
	}
	return security.LabelWithID("", name, id)
}
