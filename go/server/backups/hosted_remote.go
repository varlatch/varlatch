// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// Remote checks of a hosted copy (ADR-0040, "--verify-remote and remote
// checks of a hosted copy"). A Delivery Credential cannot read (Decision 6),
// so the read credential, a Download Token or the Archive Read Key, is given
// at invocation time, held in memory for that one call, never written, logged
// or put in an error. The copy checked is exactly the version the service
// confirmed: its version ID, size and SHA-256 equal to the progress record's.
// Then the same check as an S3 copy's (verify with a restore's writes),
// recorded against that destination, that version and those bytes only.

// OperationVerifyRemote is the operation a `backup run --verify-remote` with
// a hosted read credential names on its archive's progress records: the
// archive is held while the check waits for its confirmation.
const OperationVerifyRemote = "verify-remote"

// HostedCheck is a remote check of one hosted copy.
type HostedCheck struct {
	Destination  string              `json:"destination"`
	ArchiveID    string              `json:"archiveId"`
	VersionID    string              `json:"versionId"`
	SHA256       string              `json:"sha256"`
	Verification backup.Verification `json:"verification"`
	// RetainUntil is the checked version's confirmed retention, and ServiceAt
	// the service's clock (as varlatchd estimates it) when the check ended: a
	// caller that deletes another copy on the strength of this one knows how
	// long it is kept.
	RetainUntil string `json:"retainUntil,omitempty"`
	ServiceAt   string `json:"serviceAt,omitempty"`
}

// Passed is whether every part of the check passed.
func (c HostedCheck) Passed() bool {
	v := c.Verification
	return v.Integrity && v.Compatibility && v.KeyMatch
}

// ErrHostedCredentialNeeded refuses --verify-remote on a hosted-only
// installation without a read credential, before an archive is made.
var ErrHostedCredentialNeeded = errors.New("the backup destination is the hosted backup service, whose Delivery Credential cannot read: give --download-token-file <file> (a Download Token from the portal) or --read-key-file <file> (the Archive Read Key)")

// ErrNoHostedDestination refuses a read credential with no hosted
// destination to check.
var ErrNoHostedDestination = errors.New("no hosted backup destination is selected: a Download Token or an Archive Read Key checks a hosted copy only")

// HostedCheckTarget is the hosted destination a remote check reads: the
// one named (name), else the named destination when it is hosted, else
// the additional one. named is whether it is backup_destination's. It is
// asked before an archive is made, so a run refuses early.
func (s *Service) HostedCheckTarget(name string) (dest string, named bool, err error) {
	t, err := s.checkTarget(name)
	if err != nil {
		return "", false, err
	}
	return t.entry.Name, t.named, nil
}

func (s *Service) checkTarget(name string) (target, error) {
	targets, err := s.targets()
	if err != nil {
		return target{}, err
	}
	if name != "" {
		for _, t := range targets {
			if t.entry.Name == name {
				return t, nil
			}
		}
		return target{}, fmt.Errorf("no selected hosted destination is named %s", name)
	}
	if i := slices.IndexFunc(targets, func(t target) bool { return t.named }); i >= 0 {
		return targets[i], nil
	}
	if len(targets) > 0 {
		return targets[0], nil
	}
	return target{}, ErrNoHostedDestination
}

// HostedNamed is whether backup_destination names a hosted destination
// that is selected now.
func (s *Service) HostedNamed() bool {
	targets, err := s.targets()
	return err == nil && slices.ContainsFunc(targets, func(t target) bool { return t.named })
}

// CheckCredentialFor refuses, before any call and before an archive is made,
// a read credential the destination name cannot use: an Archive Read Key with
// no pinned archive store, or for another store, slot or installation.
func (s *Service) CheckCredentialFor(name string, cred hosted.ReadCredential) error {
	t, err := s.checkTarget(name)
	if err != nil {
		return err
	}
	if cred.Key == nil {
		return nil
	}
	if t.entry.ArchiveStore == nil {
		return hosted.ErrNoStore
	}
	return cred.Key.Match(*t.entry.ArchiveStore, t.entry.InstallationRef, t.entry.InstallationID)
}

// storageOptions are the storage and provider transports' options for t: the
// outbound address classes with the entry's own storageAllow, never
// outbound_allow.
func (s *Service) storageOptions(t target) (hosted.StorageOptions, error) {
	o := s.o.Hosted.Storage
	if s.o.Hosted.CheckAddress != nil {
		o.Check = s.o.Hosted.CheckAddress
		return o, nil
	}
	entries, err := outbound.ParseAllow(t.entry.StorageAllow)
	if err != nil {
		return o, fmt.Errorf("the hosted destination %s's storageAllow: %w", t.entry.Name, err)
	}
	o.Check = func(host string, port int, ip netip.Addr) error {
		d := outbound.Destination{Scheme: "https:", Host: outbound.NormalizeHost(host), Port: port}
		if !outbound.Decide(entries, d, []string{ip.String()}).Allowed {
			return errors.New("refused")
		}
		return nil
	}
	return o, nil
}

// VerifyHosted downloads archiveID's confirmed hosted copy from the
// destination name ("": HostedCheckTarget's choice) with cred, checks it
// is that version and those bytes, opens and checks it as a run checks
// its own archive with a restore's writes, and records the check against
// that destination, version and SHA-256 (and, when it is the named
// destination, in the status record too, so an older release sees it).
// The download is removed after. Never beside a run.
func (s *Service) VerifyHosted(ctx context.Context, name, archiveID string, cred hosted.ReadCredential) (HostedCheck, error) {
	return s.verifyHosted(ctx, name, archiveID, cred, remoteCheckOf{source: hosted.SourceCredentialFile})
}

// remoteCheckOf is who a hosted copy's check is for: its source, the web
// request (supplied-credential), the destination's identity it must still
// have, and what to do once the download is done (the credential's last
// authenticated use).
type remoteCheckOf struct {
	source     string
	requestID  string
	identity   *HostedIdentity
	downloaded func()
}

func (s *Service) verifyHosted(ctx context.Context, name, archiveID string, cred hosted.ReadCredential, of remoteCheckOf) (HostedCheck, error) {
	t, err := s.checkTarget(name)
	if err != nil {
		return HostedCheck{}, err
	}
	out := HostedCheck{Destination: t.entry.Name, ArchiveID: archiveID}
	if of.identity != nil && (!t.named || identityOf(t) != *of.identity) {
		return out, ErrIdentityChanged
	}
	if err := s.CheckCredentialFor(t.entry.Name, cred); err != nil {
		return out, err
	}
	if err := s.lockRun(ctx, false); err != nil {
		return out, err
	}
	defer s.running.Unlock()
	// Admitted on its own under maintenance admission, as the bucket check
	// is (verifyRemote): the check holds an admission slot like any
	// admitted request, so it is refused while maintenance is active and
	// counted in Busy.
	if s.o.Admission != nil {
		leave, ok := s.o.Admission.Enter()
		if !ok {
			return out, ErrMaintenanceRemote
		}
		defer leave()
	}
	ctx, cancel := context.WithTimeout(ctx, RemoteVerifyTimeout)
	defer cancel()
	key := t.entry.IdentityKey()
	p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(s.dir, Dir), archiveID, key))
	if err != nil {
		return out, err
	}
	if p == nil || p.State != hosted.StateDelivered || p.Confirmed == nil || !p.Hashed() {
		state := "no record"
		if p != nil {
			state = p.State
		}
		return out, fmt.Errorf("the archive %s has no confirmed delivery to the hosted destination %s (%s): there is no hosted copy to verify", archiveID, t.entry.Name, state)
	}
	out.VersionID, out.SHA256 = p.Confirmed.VersionID, p.SHA256
	bek, err := s.bek()
	if err != nil {
		return out, err
	}
	defer bek.Clear()
	opts, err := s.storageOptions(t)
	if err != nil {
		return out, err
	}
	ctl, err := s.control(t)
	if err != nil {
		return out, err
	}
	defer ctl.CloseIdle()
	// Within the data volume's budget, as a bucket copy's check
	// (checkRemoteSpace): the confirmed download, its decrypted pack, the
	// unpacked database and the restore's writes. No room is this host's
	// failure: nothing is recorded, and the earlier result stands.
	backupsDir := filepath.Join(s.dir, Dir)
	record, rerr := backup.ReadStatusRecord(s.dir, archiveID)
	if rerr != nil || record.ArchiveID != archiveID {
		record = backup.StatusRecord{ArchiveID: archiveID}
	}
	budget, err := s.checkRemoteSpaceFor(backupsDir, archiveID, &record, p.Size)
	if err != nil {
		return out, err
	}
	work := filepath.Join(backupsDir, ".remote-"+archiveID)
	_ = os.RemoveAll(work) // a killed verification's
	if err := os.Mkdir(work, 0o700); err != nil {
		return out, err
	}
	defer os.RemoveAll(work)
	downloaded := filepath.Join(work, archiveID+".vltbak")
	r := hosted.Retrieval{Credential: cred, Control: ctl, Storage: opts, Store: t.entry.ArchiveStore,
		InstallationRef: t.entry.InstallationRef, InstallationID: t.entry.InstallationID, Now: s.o.Now}
	if _, err := hosted.RetrieveRecorded(ctx, r, archiveID, hosted.Recorded{VersionID: p.Confirmed.VersionID, Size: p.Size, SHA256: p.SHA256}, downloaded); err != nil {
		return out, fmt.Errorf("the hosted copy of %s could not be retrieved with the %s: %w", archiveID, cred.Kind(), err)
	}
	if of.downloaded != nil {
		// The credential's last authenticated use is over: it goes now,
		// before the restore check.
		of.downloaded()
	}
	if fi, err := os.Stat(downloaded); err == nil {
		budget.used = fi.Size()
	}
	v, _, err := s.verifyIn(ctx, archiveID, downloaded, bek, work, &backup.KeyCache{}, true, budget, nil)
	if errors.Is(err, context.Canceled) {
		return out, fmt.Errorf("the check of the hosted copy of %s was cancelled: %w", archiveID, err)
	}
	if err != nil {
		return out, err
	}
	out.Verification = v
	out.RetainUntil, out.ServiceAt = p.Confirmed.RetainUntil, iso(s.serviceNow(key))
	if err := s.recordHostedCheckLocked(t, archiveID, hosted.RemoteCheck{VersionID: out.VersionID, SHA256: out.SHA256, Integrity: v.Integrity,
		Compatibility: v.Compatibility, KeyMatch: v.KeyMatch, TargetRelease: v.TargetRelease, CheckedAt: v.CheckedAt, Source: of.source, RequestID: of.requestID}); err != nil {
		return out, fmt.Errorf("the hosted copy of %s was verified, but the result could not be recorded: %w", archiveID, err)
	}
	// The check this archive was held for is done: a verify-remote hold
	// that no live command owns ends now, not at the next retention pass
	// (a live run's ends with that run).
	s.sweepOperationsLocked(archiveID)
	return out, nil
}

// recordHostedCheckLocked is RecordHostedCheck under the run lock the caller
// holds: against the exact confirmed version and bytes, or not at all. For
// the named destination the status record's delivery.remoteVerification gets
// it too ("Provenance").
func (s *Service) recordHostedCheckLocked(t target, archiveID string, rc hosted.RemoteCheck) error {
	p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(s.dir, Dir), archiveID, t.entry.IdentityKey()))
	if err != nil {
		return err
	}
	if p == nil || p.Confirmed == nil || p.State != hosted.StateDelivered {
		return fmt.Errorf("the archive %s has no confirmed delivery to this destination", archiveID)
	}
	if rc.VersionID != p.Confirmed.VersionID || rc.SHA256 != p.SHA256 {
		return fmt.Errorf("the checked copy of %s is not the version and bytes the service confirmed", archiveID)
	}
	p.Remote, p.Reported = &rc, false
	if err := s.save(p); err != nil {
		return err
	}
	if t.named {
		rec, err := backup.ReadStatusRecord(s.dir, archiveID)
		if err != nil {
			return err
		}
		if rec.Delivery == nil || rec.Delivery.Destination != t.entry.Name {
			rec.Delivery = &backup.Delivery{Destination: t.entry.Name, UploadedAt: p.Confirmed.ConfirmedAt}
		}
		rec.Delivery.RemoteVerification = &backup.Verification{Integrity: rc.Integrity, Compatibility: rc.Compatibility, KeyMatch: rc.KeyMatch,
			TargetRelease: rc.TargetRelease, CheckedAt: rc.CheckedAt}
		return backup.SaveStatus(s.dir, rec)
	}
	return nil
}

// liveOperations are the operations a command of this process runs now,
// by ID. varlatchd and an offline command never share a data directory
// (its lock), so an operation on a progress record that no command of
// this process runs belongs to a command that is gone: varlatchd
// restarted, or the offline command was killed, between the record's
// first write and the command's end.
type liveOperations struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (l *liveOperations) add(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ids == nil {
		l.ids = map[string]bool{}
	}
	l.ids[id] = true
}

func (l *liveOperations) remove(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.ids, id)
}

func (l *liveOperations) live(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ids[id]
}

// NewVerifyOperation is a fresh verify-remote operation for a run, live
// (its archive held) until EndOperation.
func (s *Service) NewVerifyOperation() *hosted.Operation {
	op := &hosted.Operation{Kind: OperationVerifyRemote, ID: ids.UUID()}
	s.ops.add(op.ID)
	return op
}

// SweepOperations is sweepOperationsLocked under the run lock: varlatchd
// runs it as it starts, when no command of its own can be running yet.
func (s *Service) SweepOperations(ctx context.Context) error {
	unlock, err := s.lockRuns(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	s.sweepOperationsLocked("")
	return nil
}

// sweepOperationsLocked ends the stale verify-remote holds of archiveID
// ("": of every archive): a verify-remote operation that no command of
// this process runs (liveOperations) never resumes (its check is
// terminal, "When the hold ends"), so its archive becomes routine.
// The caller holds the run lock. Other operations (migrate --finish's)
// end by their own durable state, never here.
func (s *Service) sweepOperationsLocked(archiveID string) {
	records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), "")
	if err != nil {
		return
	}
	for _, p := range records {
		if archiveID != "" && p.ArchiveID != archiveID || p.Operation == nil || p.Operation.Kind != OperationVerifyRemote && p.Operation.Kind != OperationWebUpgrade || s.ops.live(p.Operation.ID) {
			continue
		}
		p.Operation = nil
		if s.save(p) == nil {
			s.o.Log.Info("backup: a verify-remote hold whose command is gone ended", "archiveId", p.ArchiveID)
		}
	}
}

// ErrNotConfirmed is a hosted delivery not confirmed within the
// operation's budget: the check fails before anything else, naming the
// archive, its state and the reason.
var ErrNotConfirmed = errors.New("the hosted delivery was not confirmed in time")

// WaitConfirmed waits until archiveID's delivery to the hosted destination
// name is confirmed, until deadline (the run's reserve, counted from the
// archive's publication: RunWith's Result.Deadline, whose own hosted work
// ended then too). A confirmation seen at or after the deadline is refused.
// It works that one record only, never another archive's: each attempt runs
// under the time left, and the record is read again between attempts, and at
// once after an attempt that settled it. A state that can no longer become
// delivered ends the wait at once. While the follow-up's upload of that
// record is in flight it starts no attempt of its own, which would announce
// it again and discard that upload: it waits for that upload's outcome
// instead, within the budget.
func (s *Service) WaitConfirmed(ctx context.Context, name, archiveID string, deadline time.Time) error {
	t, err := s.checkTarget(name)
	if err != nil {
		return err
	}
	key := t.entry.IdentityKey()
	path := hosted.ProgressPath(filepath.Join(s.dir, Dir), archiveID, key)
	bctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for {
		p, err := hosted.ReadProgress(path)
		if err != nil {
			return err
		}
		switch {
		case p == nil:
			return fmt.Errorf("%w: the archive %s has no delivery record for the hosted destination %s", ErrNotConfirmed, archiveID, t.entry.Name)
		case p.State == hosted.StateDelivered && p.Confirmed != nil:
			// Recorded only once the budget ended: a confirmation then is not
			// a verification. Judged by when it was recorded, never by when
			// this wait read it.
			if !s.confirmedBefore(path, p.Confirmed, deadline) {
				return fmt.Errorf("%w: the archive %s's delivery to %s was confirmed only after the budget ended", ErrNotConfirmed, archiveID, t.entry.Name)
			}
			return nil
		case !p.Underway():
			return fmt.Errorf("%w: the archive %s's delivery to %s ended %s%s", ErrNotConfirmed, archiveID, t.entry.Name, p.State, suffix(p.Warning))
		}
		if bctx.Err() != nil {
			why := p.LastError
			if p.State == hosted.StateQueued && why == "" {
				why = "it waits for its announcement (the daily cap's place, or a backoff)"
			}
			return fmt.Errorf("%w: the archive %s is %s at %s%s", ErrNotConfirmed, archiveID, p.State, t.entry.Name, suffix(why))
		}
		wait, flight := s.stepTarget(bctx, key, path)
		if flight != nil {
			// The follow-up's attempt: its outcome, or the budget's end.
			select {
			case <-flight:
			case <-bctx.Done():
			}
			continue
		}
		if q, err := hosted.ReadProgress(path); err == nil && q != nil {
			switch {
			case q.State == hosted.StateDelivered && q.Confirmed != nil, !q.Underway():
				// Settled by its own attempt: no sleep before the record,
				// read again, says how.
				continue
			}
		}
		// Ended early with the budget: the record, read again, says where
		// it stands.
		_ = s.sleep(bctx, min(max(wait, 200*time.Millisecond), 5*time.Second))
	}
}

// stepTarget steps the record at path once when it is due, under the run
// lock (an operator's: a follow-up step that holds it yields), and says
// how long until it is due again. ctx bounds the attempt. When the
// follow-up's attempt on that record is in flight (its upload runs
// without the lock) it does nothing and returns that attempt's settled
// channel instead.
func (s *Service) stepTarget(ctx context.Context, key, path string) (time.Duration, <-chan struct{}) {
	if err := s.lockRun(ctx, true); err != nil {
		return 0, nil
	}
	defer s.running.Unlock()
	if flight := s.inFlight(path); flight != nil {
		return 0, flight
	}
	p, err := hosted.ReadProgress(path)
	if err != nil || p == nil {
		return 0, nil
	}
	if left := s.dueIn(p); left > 0 {
		return left, nil
	}
	wait := s.step(ctx, key, p)
	s.schedule(p, wait)
	return wait, nil
}

func suffix(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// endOperationWait bounds EndOperation's wait for the run lock.
var endOperationWait = 30 * time.Second

// EndOperation clears the operation op from archiveID's progress records ("": every archive's;
// every hosted destination's): the operation finished or failed for good, and a terminal check
// does not resume, so its archive becomes routine ("When the hold ends").
func (s *Service) EndOperation(ctx context.Context, archiveID string, op *hosted.Operation) error {
	if op == nil {
		return nil
	}
	// No longer live, whatever happens below: a record left with it is
	// swept by the next retention pass.
	defer s.ops.remove(op.ID)
	// A bounded wait for the run lock: a run that holds it longer (one stuck
	// in a transfer) never keeps the caller, a handler that may hold the S3
	// lock's deadline, waiting. The hold is then left to the stale-operation
	// sweep (sweepOperationsLocked), which ends it once the operation is no
	// longer live.
	lctx, cancel := context.WithTimeout(ctx, endOperationWait)
	defer cancel()
	unlock, err := s.lockRuns(lctx)
	if err != nil {
		return fmt.Errorf("the hold is left for the next retention pass to end: %w", err)
	}
	defer unlock()
	records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), "")
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range records {
		if archiveID != "" && p.ArchiveID != archiveID || p.Operation == nil || *p.Operation != *op {
			continue
		}
		p.Operation = nil
		errs = append(errs, s.save(p))
	}
	return errors.Join(errs...)
}
