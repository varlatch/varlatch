// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"errors"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// The refusals of the read credential's rules (STATE_CHANGED's reasons).
const (
	ReasonCredentialNeeded  = "read-credential-needed"
	ReasonCredentialNotUsed = "read-credential-not-used"
	ReasonCredential        = "read-credential"
	ReasonInFlight          = "in-flight"
	ReasonCredentialUnknown = "read-credential-unknown"
)

// hostedOnly is whether the gate needs a read credential; err when that
// cannot be decided (logged).
func (s *Service) hostedOnly() (bool, error) {
	if s.Hosted == nil {
		return false, nil
	}
	ok, err := s.Hosted.HostedOnly()
	if err != nil && s.Log != nil {
		s.Log.Warn("upgrade request: whether a read credential is needed cannot be decided", "error", err)
	}
	return ok, err
}

// OriginChecked is whether a request to file an upgrade must come from
// this installation's origin: when it carries a read credential (sent),
// on a hosted-only installation, and when that cannot be decided. An
// S3-destination installation's request without one is checked as it
// was before (the dashboard session's bearer).
func (s *Service) OriginChecked(sent bool) bool {
	if sent {
		return true
	}
	ok, err := s.hostedOnly()
	return ok || err != nil
}

// RequestWith is a host's forward upgrade request with the read credential cred (nil for none),
// which it clears whatever happens. Without the hosted-only layout it is Request as before, and
// a credential sent anyway is refused before any call is made with it. In the hosted-only
// layout, in this order:
//
//  1. one request in flight: a second one is refused (409) before
//     anything below;
//  2. the checks of any request (the request ID, one at a time, the
//     pre-flight), the step-up asked for without a credential (one sent
//     before the approval is refused, so it travels once), and the
//     credential's form;
//  3. the attempt charged to the rolling hour's limit, then one write
//     transaction that consumes the approval, committed: both are spent
//     whatever follows, and no network call runs inside a transaction;
//  4. the paste check (backups.PasteCheck), outside any transaction;
//  5. the credential staged under the request ID, with the identity it was
//     checked against, and only then the request filed (request.json),
//     whose failure drops it.
func (s *Service) RequestWith(ctx context.Context, req auth.Requester, version, requestID, approvalID string, cred *Supplied) (State, error) {
	defer cred.Clear()
	hostedOnly, err := s.hostedOnly()
	if err != nil {
		return State{}, stateChanged(ReasonCredentialUnknown, "Whether this upgrade needs a read credential cannot be decided: the backup destinations cannot be read (varlatchd's log has the error). Fix the configuration, or upgrade from the terminal")
	}
	if !hostedOnly {
		if cred != nil {
			return State{}, stateChanged(ReasonCredentialNotUsed, "This upgrade checks the copy at the S3 destination backup_destination names, so it needs no read credential: none was used. Send the request without one")
		}
		return s.requestFile(ctx, req, version, requestID, approvalID)
	}
	if !s.inflight.TryLock() {
		return State{}, stateChanged(ReasonInFlight, "Another upgrade request is being checked or filed: wait for it")
	}
	defer s.inflight.Unlock()
	received := time.Now()
	if cred != nil && !cred.Received.IsZero() {
		received = cred.Received
	}
	approval, parsed, err := s.admit(ctx, req, version, requestID, approvalID, cred)
	// The parsed copy is this function's: cleared whatever happens (best
	// effort, hosted.ReadCredential).
	defer parsed.Clear()
	if err != nil {
		return State{}, err
	}
	// The paste check: outside any transaction and lock but this request's
	// own, under the budget and the credential's ceiling.
	cctx, cancel := context.WithDeadline(ctx, received.Add(Ceiling))
	ident, err := s.Hosted.PasteCheck(cctx, parsed)
	cancel()
	if err != nil {
		var r *backups.PasteRefusal
		if errors.As(err, &r) {
			return State{}, stateChanged(ReasonCredential, r.Message, jsvalue.Member{Key: "check", Value: r.Class})
		}
		if errors.Is(err, backups.ErrNotHostedOnly) {
			return State{}, stateChanged(ReasonCredentialNotUsed, err.Error())
		}
		return State{}, stateChanged(ReasonCredential, "The read credential could not be checked: the backup destination's configuration cannot be read", jsvalue.Member{Key: "check", Value: backups.PasteFailed})
	}
	return s.file(ctx, req, version, requestID, approval, cred, ident)
}

// admit is RequestWith's steps 2 and 3, under the service's lock.
func (s *Service) admit(ctx context.Context, req auth.Requester, version, requestID, approvalID string, cred *Supplied) (auth.UsedApproval, hosted.ReadCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !upgraderequest.ValidRequestID(requestID) || !release.ValidVersion(version) {
		return auth.UsedApproval{}, hosted.ReadCredential{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "requestId must be a fresh upr_ id and version a release version"}
	}
	installation, err := s.Installation(ctx)
	if err != nil {
		return auth.UsedApproval{}, hosted.ReadCredential{}, err
	}
	if err := s.planInTheWay(""); err != nil {
		return auth.UsedApproval{}, hosted.ReadCredential{}, err
	}
	cur, _ := s.read()
	if !cur.Final() {
		return auth.UsedApproval{}, hosted.ReadCredential{}, stateChanged("pending", "Another upgrade request is pending or running: wait for it, or cancel it before the host takes it")
	} else if cur.Request != nil && cur.Request.ID == requestID {
		return auth.UsedApproval{}, hosted.ReadCredential{}, stateChanged("request-id-used", "This request id was used: start again for a new one")
	}
	r := s.Preflight(ctx)
	if !r.Offers(version) {
		return auth.UsedApproval{}, hosted.ReadCredential{}, stateChanged("not-offered", "An upgrade to "+version+" is not offered from the web now: every line of the Updates tab's pre-flight must pass for it; the tab shows the commands")
	}
	b := Binding(installation, s.Version, version, requestID)
	if approvalID == "" {
		if cred != nil {
			// It travels once, with the approved request.
			return auth.UsedApproval{}, hosted.ReadCredential{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "readCredential: send it with the approved request only (the Varlatch-Approval header), not before the step-up"}
		}
		return auth.UsedApproval{}, hosted.ReadCredential{}, s.Approvals.StepUpRequired(ctx, req, b)
	}
	if cred == nil {
		return auth.UsedApproval{}, hosted.ReadCredential{}, stateChanged(ReasonCredentialNeeded,
			"The backup destination is the hosted backup service, whose Delivery Credential cannot read: paste a Download Token (from the portal; it expires in an hour) or the Archive Read Key, used for this upgrade only and never stored")
	}
	parsed, err := parseSupplied(cred)
	if err != nil {
		return auth.UsedApproval{}, hosted.ReadCredential{}, err
	}
	now := s.now()
	if next, ok := s.limit.charge(now); !ok {
		return auth.UsedApproval{}, parsed, &domainerr.Error{Code: "RATE_LIMITED",
			Message: "At most 5 upgrade attempts with a read credential an hour: the next is allowed at " + next.UTC().Format(time.RFC3339),
			Details: jsvalue.Object{{Key: "reason", Value: "upgrade-attempts"}, {Key: "nextAttemptAt", Value: next.UTC().Format(time.RFC3339)}}}
	}
	var approval auth.UsedApproval
	err = s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.requestId') = ?`, RequestedEvent, requestID).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return stateChanged("request-id-used", "This request id was used: start again for a new one")
		}
		a, err := s.Approvals.ConsumeApproval(ctx, tx, req, approvalID, b)
		approval = a
		return err
	})
	if err != nil {
		// Returned to be cleared (RequestWith).
		return auth.UsedApproval{}, parsed, err
	}
	return approval, parsed, nil
}

// parseSupplied reads the pasted credential: its kind's form, with this
// package's own messages (never a part of what was pasted).
func parseSupplied(c *Supplied) (hosted.ReadCredential, error) {
	invalid := func(msg string) error { return &domainerr.Error{Code: "VALIDATION_FAILED", Message: msg} }
	if len(c.Secret) == 0 || len(c.Secret) > MaxCredentialBytes {
		return hosted.ReadCredential{}, invalid("readCredential.value: a read credential is 1 to 8192 bytes")
	}
	switch c.Kind {
	case KindToken:
		cred, err := hosted.ParseReadCredential(KindToken, c.Secret)
		if err != nil {
			return cred, invalid("readCredential: this is not a Download Token (vlbt_…): copy it from the portal again")
		}
		return cred, nil
	case KindKey:
		cred, err := hosted.ParseReadCredential(KindKey, c.Secret)
		if err != nil {
			return cred, invalid("readCredential: this is not a version 1 Archive Read Key file's content: paste the whole file")
		}
		return cred, nil
	}
	return hosted.ReadCredential{}, invalid("readCredential.kind: token or key")
}

// file is RequestWith's step 5, under the service's lock.
func (s *Service) file(ctx context.Context, req auth.Requester, version, requestID string, approval auth.UsedApproval, cred *Supplied, ident backups.HostedIdentity) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.planInTheWay(""); err != nil {
		return State{}, err
	}
	cur, _ := s.read()
	if !cur.Final() {
		return State{}, stateChanged("pending", "Another upgrade request is pending or running: wait for it, or cancel it before the host takes it")
	}
	if s.Staging == nil {
		return State{}, errors.New("upgraderequests: no staging for read credentials")
	}
	// Held before the request is visible: a helper that takes it at once
	// finds the credential already there.
	s.Staging.Stage(requestID, cred, ident, req.IdentityID)
	now := s.now()
	f := upgraderequest.NewRequest(requestID, version, req.IdentityID, now)
	last := Last{ID: requestID, From: s.Version, Version: version, RequestedBy: req.IdentityID, RequestedAt: f.RequestedAt, ExpiresAt: f.ExpiresAt}
	lastWritten, written := false, false
	err := s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		actor := req.IdentityID
		if _, err := audit.Record(ctx, tx, audit.Event{Type: RequestedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: jsvalue.Object{
			{Key: "from", Value: s.Version}, {Key: "to", Value: version}, {Key: "requestId", Value: requestID}, {Key: "expiresAt", Value: f.ExpiresAt},
			{Key: "approvalId", Value: approval.ID}, {Key: "passkeyId", Value: approval.PasskeyID}, {Key: "userVerified", Value: approval.UserVerified},
		}}); err != nil {
			return err
		}
		if err := s.writeLast(last); err != nil {
			return err
		}
		lastWritten = true
		if err := upgraderequest.WriteRequest(s.DataDir, f); err != nil {
			if errors.Is(err, upgraderequest.ErrPending) {
				return stateChanged("pending", "Another upgrade request is pending")
			}
			return err
		}
		written = true
		return nil
	})
	if err != nil {
		s.Staging.Drop(requestID)
		s.takeBack(requestID, cur.Request, lastWritten, written)
		return State{}, err
	}
	_ = upgraderequest.RemovePlan(s.DataDir) // over: the tab shows the request
	return s.Read(ctx)
}

// drop forgets the read credential held for requestID, if any.
func (s *Service) drop(requestID string) {
	if s.Staging != nil {
		s.Staging.Drop(requestID)
	}
}
