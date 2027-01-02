// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// A held credential with less than 15 minutes left of its 30 is refused at
// the claim, before an archive is made, and dropped: the run, the download
// and the check would not fit in what is left.
func TestRequestRunRefusesACredentialNearItsCeiling(t *testing.T) {
	w := newSupplyWorld(t)
	id := "upr_" + strings.Repeat("n", 26)
	ident, err := w.env.backups.HostedOnlyIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w.take(t, id, upgraderequest.BackingUp)
	before := w.archives(t)
	// Received 15 minutes and one second before: 14:59 left.
	held := w.stage(t, id, w.m.token, time.Now().Add(-(upgraderequests.Ceiling-upgraderequests.MinLeftAtClaim)-time.Second), ident)
	code, _, errOut := w.run(0, id)
	if code != ExitFailure || !strings.Contains(errOut, "left of its 30 minutes") || !strings.Contains(errOut, "no archive was made") {
		t.Fatalf("%d %q", code, errOut)
	}
	if w.archives(t) != before {
		t.Fatal("an archive was made")
	}
	if w.env.staging.Held(id) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("the credential outlived its refused claim, or was not zeroed")
	}
	if strings.Contains(errOut, w.m.token) {
		t.Fatal("the credential is in the refusal")
	}
}
