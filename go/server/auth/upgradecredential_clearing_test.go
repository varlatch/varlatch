// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// The request's own parsed copy of the credential is cleared once it is done
// with it, whether the check passed or refused: the bytes the paste check was
// given are zero after the request returns.
func TestTheParsedCredentialIsCleared(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true}
	w.hostedOnly(f)
	zero := func(where string) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.tokens) == 0 {
			t.Fatalf("%s: no check ran", where)
		}
		for _, b := range f.tokens {
			// The slice the check saw, zeroed in place.
			full := b[:cap(b)]
			if !bytes.Equal(full, make([]byte, len(full))) {
				t.Fatalf("%s: the parsed credential was not cleared", where)
			}
		}
		f.tokens = nil
	}
	// A refused check.
	f.refuse = &backups.PasteRefusal{Class: backups.PasteAmbiguous, Message: "lists none of this host's archives"}
	a := w.approved(t, requestID("a"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", marker("P"))); reasonOf(err) != upgraderequests.ReasonCredential {
		t.Fatalf("%v", err)
	}
	zero("refused")
	// A passing one: filed, the staged bytes are the request's Supplied's,
	// never the parsed copy.
	f.refuse = nil
	b := w.approved(t, requestID("b"))
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("b"), b, supplied("token", marker("P"))); err != nil {
		t.Fatal(err)
	}
	zero("filed")
}

// When whether a read credential is needed cannot be decided, a request is
// refused with its own reason before anything is spent or called, and the
// Origin check applies.
func TestAnUndecidedHostedOnlyIsRefused(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{hostedOnly: true}
	st := w.hostedOnly(f)
	a := w.approved(t, requestID("a"))
	f.hostedOnly, f.hostedErr = false, errors.New("the destinations file cannot be read")
	for _, c := range []*upgraderequests.Supplied{nil, supplied("token", marker("U"))} {
		if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, c); reasonOf(err) != upgraderequests.ReasonCredentialUnknown {
			t.Fatalf("%v", err)
		}
	}
	if f.calls.Load() != 0 || st.Held(requestID("a")) {
		t.Fatal("a check ran, or something was held")
	}
	if r, _ := upgraderequest.ReadRequest(w.data); r != nil {
		t.Fatal("filed")
	}
	if !w.svc.OriginChecked(false) {
		t.Fatal("no Origin check when it cannot be decided")
	}
	// The approval was not consumed: once the destinations read again, it
	// is still good.
	f.hostedErr, f.hostedOnly = nil, true
	if _, err := w.svc.RequestWith(w.e.ctx, w.req(), "0.52.0", requestID("a"), a, supplied("token", marker("U"))); err != nil {
		t.Fatalf("after: %v", err)
	}
}

// The Origin check applies with a credential, on a hosted-only installation,
// and not otherwise.
func TestOriginCheckedWhereACredentialIsAtStake(t *testing.T) {
	w := newUpgradeWorld(t)
	f := &fakeHosted{}
	w.hostedOnly(f)
	switch {
	case w.svc.OriginChecked(false):
		t.Fatal("checked on an S3 installation without a credential")
	case !w.svc.OriginChecked(true):
		t.Fatal("not checked with a credential")
	}
	f.hostedOnly = true
	if !w.svc.OriginChecked(false) {
		t.Fatal("not checked on a hosted-only installation")
	}
}
