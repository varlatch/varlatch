// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/ids"
)

// A web upgrade on a hosted-only installation (ADR-0040; ADR-0065). The
// upgrade gate needs an actual retrieval and restore check of the pre-upgrade
// archive, and the Delivery Credential cannot read: the Installation Admin
// pastes a Download Token or the Archive Read Key for that one upgrade. Here
// are the backup side's parts of it:
//
//   - HostedOnly and HostedOnlyIdentity: whether the gate needs one, and
//     the destination it is checked against (fixed from paste to
//     retrieval);
//   - PasteCheck: the fast usability check when it is pasted, before
//     anything is filed;
//   - VerifySupplied: the snapshot run's check of its own archive's hosted
//     copy, recorded with source supplied-credential and the request.
//
// The credential is never written, logged or put in an error here: every
// message is this package's own or the client's closed reasons.

// OperationWebUpgrade is the operation a web upgrade's snapshot names on
// its archive's progress records: held until the run ends (a web upgrade
// never resumes, so its failure ends the hold at once).
const OperationWebUpgrade = "web-upgrade"

// HostedIdentity is a hosted destination's identity as a pasted
// credential was checked against it: the entry's name, its endpoint
// origin, its installationRef and its pinned archive store.
type HostedIdentity struct {
	Name            string
	Origin          string
	InstallationRef string
	Store           backup.ArchiveStore
}

func identityOf(t target) HostedIdentity {
	id := HostedIdentity{Name: t.entry.Name, Origin: t.entry.Origin(), InstallationRef: t.entry.InstallationRef}
	if t.entry.ArchiveStore != nil {
		id.Store = *t.entry.ArchiveStore
	}
	return id
}

// ErrNotHostedOnly refuses a pasted credential when the gate is not the
// hosted copy: an S3 destination is named (it is the gate, as before), or
// none is.
var ErrNotHostedOnly = errors.New("the backup destination named is not the hosted backup service alone: the upgrade checks the named destination's copy, and needs no read credential")

// ErrIdentityChanged refuses a held credential whose destination changed
// since it was pasted: another entry named, another endpoint,
// installation or archive store, or an S3 destination named now.
var ErrIdentityChanged = errors.New("the hosted backup destination changed since the read credential was pasted (another destination, endpoint, installation or archive store, or an S3 destination named now)")

// HostedOnly is whether the named destination is the hosted service (the
// hosted-only layout): the web upgrade then asks for a read credential.
// err is a selection that cannot be read: whether one is needed is then
// not known, and the web upgrade is refused rather than offered without
// one (it would fail at the claim).
func (s *Service) HostedOnly() (bool, error) {
	targets, err := s.targets()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(targets, func(t target) bool { return t.named }), nil
}

// HostedOnlyIdentity is the named hosted destination's identity, read
// again from disk; ErrNotHostedOnly when an S3 destination, or none, is
// named.
func (s *Service) HostedOnlyIdentity() (HostedIdentity, error) {
	targets, err := s.targets()
	if err != nil {
		return HostedIdentity{}, err
	}
	for _, t := range targets {
		if t.named {
			return identityOf(t), nil
		}
	}
	return HostedIdentity{}, ErrNotHostedOnly
}

// The paste check's budget: 20 seconds in all, at most 3 listing pages with a
// Download Token, one version listing of one object name with the Archive
// Read Key.
var PasteBudget = 20 * time.Second

const PastePages = 3

// The paste check's refusals, by class.
const (
	PasteRefused      = "refused"
	PasteOtherStore   = "another-store"
	PasteNotAvailable = "not-available"
	PasteAmbiguous    = "ambiguous"
	PasteExhausted    = "budget-exhausted"
	PasteTimeout      = "timeout"
	PasteNoDelivery   = "no-delivery"
	PasteFailed       = "failed"
)

// PasteRefusal is a paste check that refused: its class and its message,
// both this package's own (never the credential, never a service's or
// provider's text).
type PasteRefusal struct {
	Class   string
	Message string
}

func (e *PasteRefusal) Error() string { return e.Message }

func refusal(class, msg string) error { return &PasteRefusal{Class: class, Message: msg} }

// PasteCheck checks a pasted read credential before an upgrade is filed:
// that it is accepted, for this installation's archive store, and sees
// the newest archive this host's progress records show as confirmed
// delivered to the named hosted destination. A listing entry matches only
// when its archive ID and confirmed version ID are a progress record's
// confirmed ones. The gate itself is the later check of the pre-upgrade
// archive; this one only spares an upgrade that would fail. It returns the
// identity it checked against.
func (s *Service) PasteCheck(ctx context.Context, cred hosted.ReadCredential) (HostedIdentity, error) {
	targets, err := s.targets()
	if err != nil {
		return HostedIdentity{}, err
	}
	var t *target
	for i := range targets {
		if targets[i].named {
			t = &targets[i]
		}
	}
	if t == nil {
		return HostedIdentity{}, ErrNotHostedOnly
	}
	ident := identityOf(*t)
	if cred.Key != nil {
		// Never sent to another store: refused before any call.
		if err := s.CheckCredentialFor(t.entry.Name, cred); err != nil {
			if errors.Is(err, hosted.ErrNoStore) {
				return ident, refusal(PasteOtherStore, hosted.ErrNoStore.Error())
			}
			return ident, refusal(PasteOtherStore, "this key is for another installation or another archive store")
		}
	}
	records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), t.entry.IdentityKey())
	if err != nil {
		return ident, err
	}
	confirmed := map[string]string{}
	expected := ""
	for _, p := range records { // newest first
		if p.State != hosted.StateDelivered || p.Confirmed == nil || p.Confirmed.VersionID == "" {
			continue
		}
		confirmed[p.ArchiveID] = p.Confirmed.VersionID
		if expected == "" {
			expected = p.ArchiveID
		}
	}
	if expected == "" {
		return ident, refusal(PasteNoDelivery, "this host has no archive confirmed delivered to "+t.entry.Name+" to check the read credential against: run a backup first")
	}
	cctx, cancel := context.WithTimeout(ctx, PasteBudget)
	defer cancel()
	timedOut := func(err error) bool {
		return cctx.Err() != nil && ctx.Err() == nil || errors.Is(err, context.DeadlineExceeded)
	}
	if cred.Key != nil {
		opts, err := s.storageOptions(*t)
		if err != nil {
			return ident, err
		}
		p, err := hosted.NewProvider(*t.entry.ArchiveStore, cred.Key, t.entry.InstallationRef, t.entry.InstallationID, hosted.ProviderOptions{Storage: opts, Now: s.o.Now})
		if err != nil {
			return ident, refusal(PasteOtherStore, "this key is for another installation or another archive store")
		}
		v, err := p.LockedVersion(cctx, expected)
		switch {
		case err == nil && v.VersionID == confirmed[expected]:
			return ident, nil
		case err == nil, errors.Is(err, hosted.ErrNoLockedVersion), errors.Is(err, hosted.ErrSeveralLocked):
			return ident, refusal(PasteNotAvailable, "the archive this host last delivered is not available there (expired or held)")
		case timedOut(err):
			return ident, refusal(PasteTimeout, "the check could not finish: try again")
		}
		return ident, refusal(PasteRefused, "the archive store refused the Archive Read Key, or could not be reached: "+closedReason(err))
	}
	ctl, err := s.control(*t)
	if err != nil {
		return ident, err
	}
	defer ctl.CloseIdle()
	found, matched := false, false
	more, err := ctl.ListFirstPages(cctx, string(cred.Token), PastePages, func(page []hosted.Listed) bool {
		for _, e := range page {
			if v, ok := confirmed[e.ArchiveID]; !ok || v != e.VersionID {
				continue
			}
			matched = true
			if e.ArchiveID == expected {
				found = true
				return false
			}
		}
		return true
	})
	switch {
	case found:
		return ident, nil
	case err != nil && timedOut(err):
		return ident, refusal(PasteTimeout, "the check could not finish: try again")
	case err != nil && (hosted.Is(err, hosted.InvalidCredential) || hosted.Is(err, hosted.CredentialRevoked)):
		return ident, refusal(PasteRefused, "this Download Token was refused (expired, revoked or not this installation's): get a new one in the portal")
	case err != nil:
		return ident, refusal(PasteFailed, "the hosted backup service's listing failed: "+closedReason(err))
	case more:
		return ident, refusal(PasteExhausted, fmt.Sprintf("budget exhausted: the check did not find this host's archive in the first %d pages; check that the Download Token is for this installation", PastePages))
	case matched:
		return ident, refusal(PasteNotAvailable, "the archive this host last delivered is not available there (expired or held)")
	}
	return ident, refusal(PasteAmbiguous, "this Download Token lists none of this host's archives: it may be for another installation, or this installation's archives there have expired or are held")
}

// closedReason is an error's text when it is one of the client's own (its
// closed reasons); otherwise a fixed word, so that nothing a service, a
// provider or an SDK said is passed on.
func closedReason(err error) string {
	var f *hosted.Failure
	var p *hosted.ProviderError
	switch {
	case errors.As(err, &f):
		return f.Error()
	case errors.As(err, &p):
		return p.Error()
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	return "a network error"
}

// NewWebUpgradeOperation is the operation of the web request requestID's
// snapshot run, live (its archive held) until EndOperation.
func (s *Service) NewWebUpgradeOperation(requestID string) *hosted.Operation {
	op := &hosted.Operation{Kind: OperationWebUpgrade, ID: requestID}
	if op.ID == "" {
		op.ID = ids.UUID()
	}
	s.ops.add(op.ID)
	return op
}

// VerifySupplied is a web upgrade's check of its pre-upgrade archive's
// hosted copy with the pasted credential: only while the named hosted
// destination still has the identity it was pasted against; downloaded
// once the credential's last authenticated use is over (before the
// restore check). It records the check with source supplied-credential
// and the request ID, and the host's clock as checkedAt.
func (s *Service) VerifySupplied(ctx context.Context, ident HostedIdentity, archiveID string, cred hosted.ReadCredential, requestID string, downloaded func()) (HostedCheck, error) {
	return s.verifyHosted(ctx, ident.Name, archiveID, cred, remoteCheckOf{source: hosted.SourceSupplied, requestID: requestID, identity: &ident, downloaded: downloaded})
}
