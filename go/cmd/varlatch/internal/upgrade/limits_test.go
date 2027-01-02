// SPDX-License-Identifier: Apache-2.0

package upgrade

import (
	"strings"
	"testing"

	journal "github.com/varlatch/varlatch/go/lib/upgradejournal"
)

// limitedBindings refuses a rollback to a release before LimitsSince while
// limited OIDC bindings are live, and only then.
func TestLimitedBindingsBlockARollbackBelowLimits(t *testing.T) {
	count := func(n int64) *int64 { return &n }
	for _, c := range []struct {
		from, to string
		limited  *int64
		refused  string
	}{
		{"0.50.2", "0.53.0", count(1), "1 limited OIDC binding is live"},
		{"0.50.2", "0.53.0", count(3), "3 limited OIDC bindings are live"},
		{"0.50.0-rc.4", "0.52.0", count(1), "0.50.0-rc.4, before 0.51.0"},
		{"0.50.2", "0.53.0", count(0), ""},
		{"0.51.0", "0.53.0", count(2), ""},
		{"0.52.0", "0.53.0", count(2), ""},
		{"0.51.0-rc.1", "0.53.0", count(2), "2 limited OIDC bindings are live"},
		// A varlatchd that does not count them: none can be live before
		// limits; from them on, it is not known.
		{"0.50.0-rc.4", "0.50.0-rc.5", nil, ""},
		{"0.50.2", "0.51.0", nil, "does not say whether a limited OIDC binding is live"},
		{"0.51.0", "0.52.0", nil, ""},
	} {
		err := limitedBindings(&journal.Journal{From: c.from, To: c.to}, identity{LimitedOIDCBindings: c.limited})
		switch {
		case c.refused == "" && err != nil:
			t.Errorf("%s from %s: %v", c.from, c.to, err)
		case c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused) || !strings.Contains(err.Error(), "revoke")):
			t.Errorf("%s from %s: %v, want %q", c.from, c.to, err, c.refused)
		}
	}
}
