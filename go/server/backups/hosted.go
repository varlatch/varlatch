// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// The hosted delivery engine (ADR-0040). A run delivers its own archive to
// the named hosted destination or the additional one, within a reserve of 10
// minutes, every step under a context that ends with it; the follow-up loop
// (DeliveryLoop) works through the rest, one record at a time, taking the run
// lock for each and reading the record again under it. A run, a remote check
// or an activation that wants the lock cancels the follow-up's step (which
// ends retryable) instead of waiting for it, except an upload: the follow-up
// lets the run lock go while it uploads, so a scheduled run never restarts a
// long upload from its first byte (it queues its own delivery behind it), and
// takes the lock again to record the outcome, on the record as it is then.
//
// Every step is one network call, and the progress record is written
// before the next step depends on it. The order of a delivery is v1's:
// announce (a new announceId per attempt, noted before it is sent), the
// upload to the presigned URL, complete with the version the upload
// returned. An announcement with no recorded answer is reconciled before
// anything else is decided about it: after 2 minutes of varlatchd's
// running time, complete with that announceId fences the attempt at the
// service, and the answer is taken only when its size and SHA-256 are the
// archive's own. The same check applies to every complete answer.

// Engine timings.
const (
	// reconcileAfter is how long an unanswered announcement waits, in
	// varlatchd's running time, before it is reconciled.
	reconcileAfter = 2 * time.Minute
	// queuedBackoff doubles from 1 minute to 1 hour; pendingBackoff caps
	// a pending archive's at 15 minutes.
	queuedBackoffMin  = time.Minute
	queuedBackoffMax  = time.Hour
	pendingBackoffMax = 15 * time.Minute
	// runReserve is a run's budget for its own archive.
	runReserve = 10 * time.Minute
	// metaFresh is how long a GET /v1/meta answer is used.
	metaFresh = 24 * time.Hour
	// capWindow is the daily cap's rolling window; notEntitledWait is how
	// long NOT_ENTITLED stops a destination (until the daily check).
	capWindow       = 24 * time.Hour
	notEntitledWait = 24 * time.Hour
	// reserveWindow is how long an acceptance keeps the operator's place:
	// the cap's window and a margin of 15 minutes of service time, so an
	// estimate of the service's clock off by minutes keeps the place
	// rather than spending it.
	reserveWindow = capWindow + 15*time.Minute
	// uploadStopWait bounds how long an unpair waits for a cancelled
	// upload to have ended.
	uploadStopWait = 30 * time.Second
	// followUpTick bounds the loop's sleep.
	followUpTick = 30 * time.Second
	// maxRunSteps bounds a run's steps for one destination: a delivery is
	// a handful (announce and upload, complete, report), so more is a loop.
	maxRunSteps = 32
	// followYield is how long a run waits for a cancelled follow-up step
	// to let the run lock go.
	followYield = 30 * time.Second
	// retryAtMax bounds a recorded RetryAt after a restart, as a sanity
	// cap only: a server-directed wait (NOT_ENTITLED's day, a Retry-After,
	// the daily cap's reservation) is kept whole, and a wall clock
	// stepped back never parks a record for longer.
	retryAtMax = 24 * time.Hour
	// offsetSaved is how much the service's clock offset must move
	// before it is written again.
	offsetSaved = time.Minute
)

// HostedOptions adjust the hosted delivery (tests).
type HostedOptions struct {
	Control hosted.Options
	Storage hosted.StorageOptions
	// CheckAddress replaces the storage connections' address check.
	CheckAddress hosted.AddressCheck
	// Monotonic is varlatchd's running clock (nil: time since the service
	// was made, on Go's monotonic clock).
	Monotonic func() time.Duration
	// Reserve replaces the run's 10 minutes.
	Reserve time.Duration
	// Sleep waits d or until ctx ends (nil: a timer).
	Sleep func(ctx context.Context, d time.Duration) error
	// crash, when set, is called at the engine's crash points (tests).
	crash func(point string)
}

// crashPoint is a point where a crash leaves the records as they are.
func (s *Service) crashPoint(point string) {
	if s.o.Hosted.crash != nil {
		s.o.Hosted.crash(point)
	}
}

// RunOptions are an operator's run's ("Operator priority").
type RunOptions struct {
	// Operator: a run an operator started (backup run from the terminal,
	// a migration's final archive, the web upgrade's snapshot, setup's
	// first backup). It may use the place the daily cap keeps for it.
	Operator bool
	// LocalOnly: the archive is delivered nowhere, neither to the named
	// destination nor to an additional one (a managed container upgrade the
	// admin confirmed without an off-site copy).
	LocalOnly bool
	// QueueAdditional: an additional hosted destination's delivery is only
	// recorded, for varlatchd's follow-up to make. Only the named
	// destination's copy counts for a run a managed container verifies
	// (--verify-remote), as its upgrade does before and during the stop.
	QueueAdditional bool
	// Operation names the operation whose outcome depends on this
	// archive's hosted copy; the archive is held while it is set.
	Operation *hosted.Operation
	// Budget, when set, bounds everything the run does for its hosted
	// deliveries once the archive is in place (a verify-remote's
	// confirmation budget: the run's 10-minute reserve counted from
	// the archive's publication, never fresh after the hash pass or an
	// S3 upload): the hash pass and every step run under a context that
	// ends then. Result.Deadline is that end.
	Budget time.Duration
}

// HostedResult is a run's delivery to one hosted destination. Recorded is
// whether its progress record was written, so varlatchd's follow-up carries
// an underway delivery on (setup counts a run whose named hosted delivery is
// still under way as made only then).
type HostedResult struct {
	Destination string `json:"destination"`
	Named       bool   `json:"named"`
	State       string `json:"state"`
	Error       string `json:"error,omitempty"`
	Recorded    bool   `json:"recorded,omitempty"`
	// PairAgain: the destination needs pairing again (its Delivery Credential
	// was refused, now or before), so the follow-up does not carry this
	// delivery on until it is paired again.
	PairAgain bool `json:"pairAgain,omitempty"`
}

// engine is the delivery's memory: backoffs and the monotonic stamps of
// the reconciliation waits, never written (a restart starts them again,
// and time while varlatchd is down is not counted).
type engine struct {
	mu    sync.Mutex
	start time.Time
	seen  map[string]time.Duration
	due   map[string]time.Duration
	// backoff and pending are a record's last wait after a failure, and
	// after a pending answer: the next one doubles it.
	backoff map[string]time.Duration
	pending map[string]time.Duration
	meta    map[string]metaAt
	// service is each destination's clock: its last Date header, and
	// varlatchd's running time when it arrived. saved is the offset to
	// the host's clock last written to the destination's state.
	service map[string]serviceAt
	saved   map[string]time.Duration
	// confirmed is when this process recorded each record's confirmation
	// (time.Now, with its monotonic reading), by the record's path: the
	// moment a wait judges its lateness by. Entries older than confirmedKept
	// are dropped as one is added.
	confirmed map[string]confirmedAt
	wake      chan struct{}
}

type confirmedAt struct {
	versionID string
	at        time.Time
}

// confirmedKept bounds how long a confirmation's moment is remembered:
// longer than any wait's budget (runReserve).
const confirmedKept = time.Hour

type serviceAt struct {
	date time.Time
	at   time.Duration
}

type metaAt struct {
	meta hosted.Meta
	at   time.Duration
}

func (s *Service) eng() *engine {
	s.engOnce.Do(func() {
		s.engine = &engine{start: time.Now(), seen: map[string]time.Duration{}, due: map[string]time.Duration{}, backoff: map[string]time.Duration{},
			pending: map[string]time.Duration{}, meta: map[string]metaAt{}, service: map[string]serviceAt{}, saved: map[string]time.Duration{},
			confirmed: map[string]confirmedAt{}, wake: make(chan struct{}, 1)}
	})
	return s.engine
}

// mono is varlatchd's running time.
func (s *Service) mono() time.Duration {
	if s.o.Hosted.Monotonic != nil {
		return s.o.Hosted.Monotonic()
	}
	return time.Since(s.eng().start)
}

func (s *Service) sleep(ctx context.Context, d time.Duration) error {
	if s.o.Hosted.Sleep != nil {
		return s.o.Hosted.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// followHold is the follow-up's hold of the run lock (s.running): while one
// of its steps holds it, cancel ends that step. waiting counts those who want
// the lock; the follow-up takes it for no new step meanwhile. upload is the
// follow-up's upload under way without the lock. flight is the same upload
// until the step that started it has recorded its outcome (or given up) and
// let the lock go: the record is that attempt's until then.
type followHold struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	waiting atomic.Int32
	upload  *uploadHold
	flight  *uploadHold
}

// uploadHold is an upload the follow-up runs without the run lock: key is
// its destination's identity key, path its progress record's, stop ends
// it, done is closed once it has ended, and settled once its step has
// written its outcome and let the run lock go.
type uploadHold struct {
	key     string
	path    string
	stop    context.CancelFunc
	done    chan struct{}
	settled chan struct{}
}

// followStep is one follow-up step's hold of the run lock.
type followStep struct {
	s      *Service
	base   context.Context
	ctx    context.Context
	cancel context.CancelFunc
	held   bool
	// stale: the record changed while the lock was let go (or the lock
	// could not be taken again), so the step's outcome is not written.
	stale bool
	// flight is the upload this step ran without the lock, settled at
	// release.
	flight *uploadHold
}

// lockFollow takes the run lock for one follow-up step, when no one is
// waiting for it: the step's context ends when ctx does or when someone
// wants the lock. release lets it go.
func (s *Service) lockFollow(ctx context.Context) (*followStep, bool) {
	if s.follow.waiting.Load() > 0 {
		return nil, false
	}
	s.follow.mu.Lock()
	defer s.follow.mu.Unlock()
	if !s.running.TryLock() {
		return nil, false
	}
	step, cancel := context.WithCancel(ctx)
	s.follow.cancel = cancel
	return &followStep{s: s, base: ctx, ctx: step, cancel: cancel, held: true}, true
}

func (f *followStep) release() {
	f.s.follow.mu.Lock()
	defer f.s.follow.mu.Unlock()
	f.cancel()
	if f.held {
		f.s.follow.cancel = nil
		f.held = false
		f.s.running.Unlock()
	}
	if h := f.flight; h != nil {
		if f.s.follow.flight == h {
			f.s.follow.flight = nil
		}
		close(h.settled)
		f.flight = nil
	}
}

// unlocked runs upload without the run lock: a run started meanwhile goes
// ahead beside it rather than cancelling it, and queues its own delivery for
// the follow-up. Only stopUpload (an unpair, an operator's run) or the
// follow-up's own end stops it; the storage's deadline bounds it. Then it
// takes the lock again, waiting for a run that holds it; false when ctx ended
// first (the lock is not held then). key is the upload's destination (an
// unpair stops only its own's), path its record's: the record is in flight
// (inFlight) until release.
func (f *followStep) unlocked(key, path string, upload func(ctx context.Context)) bool {
	s := f.s
	uctx, stop := context.WithCancel(f.base)
	h := &uploadHold{key: key, path: path, stop: stop, done: make(chan struct{}), settled: make(chan struct{})}
	s.follow.mu.Lock()
	s.follow.cancel, s.follow.upload, f.held = nil, h, false
	s.follow.flight, f.flight = h, h
	s.running.Unlock()
	s.follow.mu.Unlock()
	func() {
		// Any unwind (a panic a caller recovers too) ends the upload's
		// registration: never an upload left under way that no one runs,
		// which a run would queue behind and an unpair would wait for.
		defer func() {
			stop()
			s.follow.mu.Lock()
			s.follow.upload = nil
			close(h.done)
			s.follow.mu.Unlock()
		}()
		upload(uctx)
	}()
	for {
		s.follow.mu.Lock()
		if s.running.TryLock() {
			s.follow.cancel, f.held = f.cancel, true
			s.follow.mu.Unlock()
			return true
		}
		s.follow.mu.Unlock()
		t := time.NewTimer(20 * time.Millisecond)
		select {
		case <-f.base.Done():
			t.Stop()
			return false
		case <-t.C:
		}
	}
}

// uploading is whether the follow-up has an upload under way without the
// run lock.
func (s *Service) uploading() bool {
	s.follow.mu.Lock()
	defer s.follow.mu.Unlock()
	return s.follow.upload != nil
}

// inFlight is closed once the follow-up's attempt on the record at path,
// whose upload runs (or ran) without the run lock, has written its
// outcome and let the lock go; nil when no such attempt is under way. A
// caller that holds the run lock and sees nil knows none can start
// before it lets the lock go (the follow-up starts one only under it).
func (s *Service) inFlight(path string) <-chan struct{} {
	s.follow.mu.Lock()
	defer s.follow.mu.Unlock()
	if h := s.follow.flight; h != nil && h.path == path {
		return h.settled
	}
	return nil
}

// errUploadNotEnded is a cancelled upload that had not ended when the
// wait for it did.
var errUploadNotEnded = errors.New("the hosted upload under way to this destination has not ended yet, and its progress records are unchanged")

// stopUpload ends the follow-up's upload under way to the destination key
// ("": to any), if any, and waits for it to have ended: until ctx ends, and
// at most uploadStopWait. It is nil once no such upload is under way,
// errUploadNotEnded when the one cancelled is still running. An upload to
// another destination goes on (an unpair stops only its own destination's).
// The caller holds the run lock: the follow-up records nothing of it before
// the caller lets the lock go, and then only on the record as the caller left
// it.
func (s *Service) stopUpload(ctx context.Context, key string) error {
	s.follow.mu.Lock()
	h := s.follow.upload
	s.follow.mu.Unlock()
	if h == nil || key != "" && h.key != key {
		return nil
	}
	h.stop()
	t := time.NewTimer(uploadStopWait)
	defer t.Stop()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
	case <-t.C:
	}
	// Ended meanwhile counts.
	select {
	case <-h.done:
		return nil
	default:
		return errUploadNotEnded
	}
}

// lockRun takes the run lock for a run, a remote check or an activation.
// A follow-up step that holds it is cancelled (it ends retryable) and the
// lock waited for. Anything else holding it is ErrRunning, unless patient:
// then it is waited for until ctx ends.
func (s *Service) lockRun(ctx context.Context, patient bool) error {
	s.follow.waiting.Add(1)
	defer s.follow.waiting.Add(-1)
	yield := time.Now().Add(followYield)
	for {
		s.follow.mu.Lock()
		if s.running.TryLock() {
			s.follow.mu.Unlock()
			return nil
		}
		cancel := s.follow.cancel
		s.follow.mu.Unlock()
		switch {
		case cancel != nil:
			cancel()
			if !patient && time.Now().After(yield) {
				return ErrRunning
			}
		case !patient:
			return ErrRunning
		}
		t := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			if patient {
				return fmt.Errorf("a backup run is still under way: %w", ctx.Err())
			}
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Wake asks the follow-up loop to look now.
func (s *Service) Wake() {
	select {
	case s.eng().wake <- struct{}{}:
	default:
	}
}

// target is one hosted destination of the running selection.
type target struct {
	entry backup.HostedDestination
	named bool
	file  string
}

func (s *Service) stateDir(file string) string {
	if s.o.ConfigDir != "" {
		return s.o.ConfigDir
	}
	return filepath.Dir(file)
}

// targets are the hosted destinations a run delivers to now: the named
// one when it is hosted, and the additional one; neither when an unpair
// detached it.
func (s *Service) targets() ([]target, error) {
	file, name := s.Selection()
	if file == "" {
		return nil, s.cloudProblem()
	}
	sel, err := backup.ReadSelection(file, name, s.stateDir(file))
	if err != nil {
		return nil, err
	}
	var out []target
	if sel.Hosted != nil {
		out = append(out, target{entry: *sel.Hosted, named: true, file: file})
	}
	if sel.Additional != nil {
		out = append(out, target{entry: *sel.Additional, file: file})
	}
	return out, nil
}

// targetFor is the selected hosted destination of identity key, read
// again from disk: ok false when none is selected now.
func (s *Service) targetFor(key string) (target, bool, error) {
	targets, err := s.targets()
	if err != nil {
		return target{}, false, err
	}
	for _, t := range targets {
		if t.entry.IdentityKey() == key {
			return t, true, nil
		}
	}
	return target{}, false, nil
}

// credential reads the entry's Delivery Credential at each attempt: never
// kept across attempts, bound to the entry.
func (s *Service) credential(t target) (string, [32]byte, error) {
	path := t.entry.CredentialPath(t.file)
	c, err := hosted.ReadCredentialFile(path)
	if err != nil {
		return "", [32]byte{}, fmt.Errorf("the Delivery Credential file %s: %w", path, err)
	}
	if err := c.BoundTo(t.entry); err != nil {
		return "", [32]byte{}, err
	}
	if info, err := os.Stat(path); err == nil {
		if why := hosted.CredentialModeProblem(path, info, os.Getgid()); why != "" {
			s.o.Log.Warn("backup: " + why)
		}
	}
	return c.DeliveryCredential, sha256.Sum256([]byte(c.DeliveryCredential)), nil
}

func (s *Service) control(t target) (*hosted.Control, error) {
	o := s.o.Hosted.Control
	key := t.entry.IdentityKey()
	o.Observe = func(date time.Time) { s.observeService(key, date) }
	return hosted.NewControl(t.entry.Endpoint, o)
}

// observeService notes the service's clock from an answer's Date header
// (the daily cap): in memory, against varlatchd's running clock, and,
// when it moved by a minute or more, as the offset to the host's clock in
// the destination's state, for after a restart.
func (s *Service) observeService(key string, date time.Time) {
	e := s.eng()
	offset := date.Sub(s.o.Now())
	e.mu.Lock()
	e.service[key] = serviceAt{date: date, at: s.mono()}
	last, ok := e.saved[key]
	e.mu.Unlock()
	if ok && (offset-last).Abs() < offsetSaved {
		return
	}
	s.writeState(key, s.readState(key))
}

// serviceNow is the service's clock now, as varlatchd estimates it: its
// last Date header plus varlatchd's running time since (a step of the
// host's clock changes nothing), or, before this process has an answer,
// the host's clock plus the offset last recorded.
func (s *Service) serviceNow(key string) time.Time {
	e := s.eng()
	e.mu.Lock()
	at, ok := e.service[key]
	e.mu.Unlock()
	if ok {
		return at.date.Add(s.mono() - at.at)
	}
	if st := s.readState(key); st.ServiceOffsetMs != nil {
		return s.o.Now().Add(time.Duration(*st.ServiceOffsetMs) * time.Millisecond)
	}
	return s.o.Now()
}

// serviceTimeSeen is whether this process has the service's time for key
// from one of its answers (serviceNow then does not rest on the host
// clock).
func (s *Service) serviceTimeSeen(key string) bool {
	e := s.eng()
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.service[key]
	return ok
}

// retentionOver is whether p's confirmed retention (retainUntil) has passed
// in the service's time (serviceNow): the service may then have let the
// version go, and forget the archive, as its contract allows. Such a delivery
// is never asked about again, nor marked lost. The service
// keeps answering delivered for an expired version; one that forgets it
// answers ARCHIVE_UNKNOWN, which is no loss.
func (s *Service) retentionOver(p *hosted.Progress) bool {
	if p.Confirmed == nil {
		return false
	}
	until, ok := hosted.ParseTimestamp(p.Confirmed.RetainUntil)
	return ok && s.serviceNow(p.Identity()).After(until)
}

// storage is the storage transport for t: the outbound address classes with
// the entry's own storageAllow, never outbound_allow.
func (s *Service) storage(t target) (*hosted.Storage, error) {
	o := s.o.Hosted.Storage
	if s.o.Hosted.CheckAddress != nil {
		o.Check = s.o.Hosted.CheckAddress
		return hosted.NewStorage(o), nil
	}
	entries, err := outbound.ParseAllow(t.entry.StorageAllow)
	if err != nil {
		return nil, fmt.Errorf("the hosted destination %s's storageAllow: %w", t.entry.Name, err)
	}
	o.Check = func(host string, port int, ip netip.Addr) error {
		d := outbound.Destination{Scheme: "https:", Host: outbound.NormalizeHost(host), Port: port}
		if !outbound.Decide(entries, d, []string{ip.String()}).Allowed {
			return errors.New("refused")
		}
		return nil
	}
	return hosted.NewStorage(o), nil
}

// destState is a destination's standing answers (decision on the "pair
// again"): backups/hosted-<identityKey>.state.json, the service user's,
// so status and doctor read it and a restart does not retry a revoked
// credential at every follow-up. Activation (pair, unpair) removes it.
type destState struct {
	// PairAgain is the code that stopped the destination
	// (CREDENTIAL_REVOKED or INVALID_CREDENTIAL), until it is paired again.
	PairAgain string `json:"pairAgain,omitempty"`
	// NotEntitledUntil is when the daily check asks again; Cutoff is the
	// service's details.cutoff.
	NotEntitledUntil string `json:"notEntitledUntil,omitempty"`
	Cutoff           string `json:"cutoff,omitempty"`
	// CredentialAcceptedAt is the host's clock at the last answer that
	// accepted the credential.
	CredentialAcceptedAt string `json:"credentialAcceptedAt,omitempty"`
	// ServiceOffsetMs is the service's clock less the host's, as last
	// observed (the daily cap counts in the service's time).
	ServiceOffsetMs *int64 `json:"serviceOffsetMs,omitempty"`
}

func (s *Service) statePath(key string) string {
	return filepath.Join(s.dir, Dir, "hosted-"+key+".state.json")
}

// maxStateBytes bounds a destination state's read.
const maxStateBytes = 16 << 10

// readState reads a destination's state as a trusted record
// (backup.ReadTrustedFile: never through a link, never waiting on a pipe,
// bounded). One that cannot be read is reported and taken as empty: the
// service's answers set it again.
func (s *Service) readState(key string) destState {
	var st destState
	raw, err := backup.ReadTrustedFile(s.statePath(key), maxStateBytes)
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &st)
	}
	if err != nil {
		s.o.Log.Warn("backup: a hosted destination's state cannot be read", "file", filepath.Base(s.statePath(key)), "error", err)
		return destState{}
	}
	return st
}

// writeState writes a destination's state, with the service's clock
// offset as this process last observed it.
func (s *Service) writeState(key string, st destState) {
	e := s.eng()
	e.mu.Lock()
	if at, ok := e.service[key]; ok {
		// The offset at the observation: the date less the host's clock
		// then (the running time since passed on both clocks).
		offset := at.date.Sub(s.o.Now().Add(at.at - s.mono()))
		ms := offset.Milliseconds()
		st.ServiceOffsetMs = &ms
		e.saved[key] = offset
	}
	e.mu.Unlock()
	b, _ := json.Marshal(st)
	if err := hosted.WriteFileSynced(s.statePath(key), b, 0o600, -1, -1); err != nil {
		s.o.Log.Warn("backup: cannot record the hosted destination's state", "error", err)
	}
}

// ReadHostedState is a destination's state, for status and doctor.
func (s *Service) ReadHostedState(key string) (pairAgain, cutoff, acceptedAt string) {
	st := s.readState(key)
	return st.PairAgain, st.Cutoff, st.CredentialAcceptedAt
}

// save writes the record; a failure is logged and the step's outcome
// stays in memory until the next write.
func (s *Service) save(p *hosted.Progress) error {
	err := hosted.SaveProgress(filepath.Join(s.dir, Dir), p)
	if err != nil {
		s.o.Log.Warn("backup: cannot record a hosted delivery's progress", "archiveId", p.ArchiveID, "error", err)
	}
	return err
}

func (s *Service) recordPath(p *hosted.Progress) string {
	return hosted.ProgressPath(filepath.Join(s.dir, Dir), p.ArchiveID, p.Identity())
}

// creditWait adds the running time since this record was last seen to an
// unreconciled announcement's wait (monotonic: a jump of the wall clock
// changes nothing; time while varlatchd is down is not counted).
func (s *Service) creditWait(p *hosted.Progress) {
	e := s.eng()
	now := s.mono()
	path := s.recordPath(p)
	e.mu.Lock()
	last, ok := e.seen[path]
	e.seen[path] = now
	e.mu.Unlock()
	if ok && p.Unreconciled() && now > last {
		p.Announce.WaitedMs += (now - last).Milliseconds()
		_ = s.save(p)
	}
}

// stampWait starts a new announcement's wait now: time before the send
// never counts.
func (s *Service) stampWait(p *hosted.Progress) {
	e := s.eng()
	e.mu.Lock()
	e.seen[s.recordPath(p)] = s.mono()
	e.mu.Unlock()
}

// nextWait is the next wait of a record in a row of them: first the
// floor, then the previous wait doubled, up to limit; never under the
// service's latest ask. The doubling goes on from the previous wait, so a
// short hint after a long one never starts it again from the hint.
func (e *engine) nextWait(waits map[string]time.Duration, path string, floor, limit, asked time.Duration) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := floor
	if prev, ok := waits[path]; ok {
		d = min(max(prev*2, floor), limit)
	}
	d = max(d, asked)
	waits[path] = d
	return d
}

// backoffFor is the next wait after a failure: doubling from a minute,
// capped, never under the service's own ask.
func (s *Service) backoffFor(p *hosted.Progress, asked time.Duration) time.Duration {
	limit := queuedBackoffMax
	if p.State == hosted.StatePending {
		limit = pendingBackoffMax
	}
	e := s.eng()
	return e.nextWait(e.backoff, s.recordPath(p), queuedBackoffMin, limit, asked)
}

// pendingWait is the wait after a pending answer: the service's hint the
// first time, then the previous wait doubled with each pending answer in a
// row, up to 15 minutes, and never under the latest hint.
func (s *Service) pendingWait(p *hosted.Progress, hint time.Duration) time.Duration {
	hint = max(hint, time.Second)
	e := s.eng()
	return e.nextWait(e.pending, s.recordPath(p), hint, pendingBackoffMax, hint)
}

func (s *Service) resetBackoff(p *hosted.Progress) {
	e := s.eng()
	e.mu.Lock()
	delete(e.backoff, s.recordPath(p))
	delete(e.pending, s.recordPath(p))
	e.mu.Unlock()
}

// schedule notes when a record is next due after a step: in memory, on
// varlatchd's running clock, and as the record's RetryAt (the host's
// clock), so a restart keeps a service's hint and a backoff.
func (s *Service) schedule(p *hosted.Progress, wait time.Duration) {
	e := s.eng()
	path := s.recordPath(p)
	now := s.mono()
	e.mu.Lock()
	if wait == done {
		delete(e.due, path)
	} else {
		e.due[path] = now + wait
	}
	e.mu.Unlock()
	retry := ""
	if wait > 0 {
		retry = iso(s.o.Now().Add(wait))
	}
	if p.RetryAt != retry {
		p.RetryAt = retry
		_ = s.save(p)
	}
}

// dueIn is how long until a record is due: from memory, or after a
// restart from its RetryAt (at most retryAtMax away, a sanity cap).

func (s *Service) dueIn(p *hosted.Progress) time.Duration {
	e := s.eng()
	path := s.recordPath(p)
	now := s.mono()
	e.mu.Lock()
	defer e.mu.Unlock()
	due, ok := e.due[path]
	if !ok {
		at, ok := hosted.ParseTimestamp(p.RetryAt)
		if !ok {
			return 0
		}
		due = now + min(at.Sub(s.o.Now()), retryAtMax)
		e.due[path] = due
	}
	return due - now
}

// failed records a step's failure on the record: the reason only, never a
// URL or the service's text.
func (s *Service) failed(p *hosted.Progress, err error, asked time.Duration) time.Duration {
	p.LastError = failureText(err)
	_ = s.save(p)
	return s.backoffFor(p, asked)
}

func failureText(err error) string {
	var f *hosted.Failure
	if errors.As(err, &f) {
		return f.Error()
	}
	return err.Error()
}

func (s *Service) archivePath(id string) string { return filepath.Join(s.dir, Dir, id+".vltbak") }

func present(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// done is a step's outcome when nothing more is to be done now.
const done = time.Duration(-1)

// step does the next thing a record needs: one call, its outcome written.
// It returns when to step again (done: settled, or stopped until
// something changes).
// The destination is read again from disk at every step (targetFor): a
// re-pair that names a new credential file meanwhile is what the next
// step uses.
func (s *Service) step(ctx context.Context, key string, p *hosted.Progress) time.Duration {
	return s.stepWith(ctx, key, p, nil)
}

// stepWith is step; follow is the follow-up's hold of the run lock (nil
// in a run), which an upload lets go of while it runs.
func (s *Service) stepWith(ctx context.Context, key string, p *hosted.Progress, follow *followStep) time.Duration {
	if p.Identity() != key || p.State == hosted.StateUnpaired || !needsWork(p) {
		return done
	}
	if ctx.Err() != nil {
		// Stopped (the run's reserve, or a run wants the lock): nothing is
		// sent now.
		return time.Second
	}
	t, ok, err := s.targetFor(key)
	if err != nil {
		return s.failed(p, err, 0)
	}
	if !ok {
		// Not selected now: a recheck no longer holds the archive
		// (holdsByArchive), but stays recorded, so that the destination
		// selected again (even by hand, without a re-pair) still asks about
		// it.
		return done
	}
	st := s.readState(key)
	if st.PairAgain != "" {
		if p.Underway() && !p.Hashed() {
			// Hashing asks the service nothing, and an archive that is not
			// hashed may never be evicted (Progress.Protected).
			return s.hash(ctx, p)
		}
		return done
	}
	s.creditWait(p)
	if p.Unreconciled() {
		if left := reconcileAfter - time.Duration(p.Announce.WaitedMs)*time.Millisecond; left > 0 {
			return left
		}
	}
	if p.Underway() && !p.Hashed() {
		return s.hash(ctx, p)
	}
	cred, sum, err := s.credential(t)
	if err != nil {
		return s.failed(p, err, 0)
	}
	ctl, err := s.control(t)
	if err != nil {
		return s.failed(p, err, 0)
	}
	defer ctl.CloseIdle()
	call := &call{s: s, t: t, p: p, ctl: ctl, cred: cred, sum: sum, st: st, ctx: ctx, follow: follow}
	switch {
	case p.Unreconciled():
		return call.reconcile()
	case p.State == hosted.StateDelivered && p.Recheck:
		return call.recheck()
	case p.State == hosted.StateDelivered:
		return call.report()
	case p.State == hosted.StateAccepted && p.PutStarted != "":
		// Its PUT may have reached the storage (a crash, a lost or proxied
		// answer): the service is asked first, without a version (v1's
		// crash-recovery order); only upload-again leads to another PUT.
		return call.complete()
	case p.State == hosted.StateQueued || p.State == hosted.StateAccepted:
		return call.announce()
	default:
		return call.complete()
	}
}

// needsWork is whether a record has a step to take.
func needsWork(p *hosted.Progress) bool {
	return p.Unreconciled() || p.Underway() || p.State == hosted.StateDelivered && (p.Recheck || !p.Reported)
}

// hash records the size and sums of a record saved before its archive was
// hashed (the run stopped between the two): from the archive on the host,
// never announced or refused on a size it never had. Until then the
// archive is held and never evicted (Progress.Protected).
func (s *Service) hash(ctx context.Context, p *hosted.Progress) time.Duration {
	archive := s.archivePath(p.ArchiveID)
	if !present(archive) {
		p.State, p.Warning = hosted.StateLostLocally, "the archive is no longer on this host"
		_ = s.save(p)
		return done
	}
	sums, err := hosted.HashFile(archive, s.pace(ctx, time.Now()))
	if err != nil {
		return s.failed(p, err, 0)
	}
	p.Size, p.SHA256, p.MD5 = sums.Size, sums.SHA256, sums.MD5
	if s.save(p) != nil {
		p.Size, p.SHA256, p.MD5 = 0, "", ""
		return s.backoffFor(p, 0)
	}
	return 0
}

// call is one step's context.
type call struct {
	s    *Service
	t    target
	p    *hosted.Progress
	ctl  *hosted.Control
	cred string
	sum  [32]byte
	st   destState
	ctx  context.Context
	// follow is the follow-up's hold of the run lock (nil in a run).
	follow *followStep
}

func (c *call) now() string { return iso(c.s.o.Now()) }

// serviceNow is the service's clock now, as an acceptance is recorded (the
// daily cap counts in it).
func (c *call) serviceNow() string { return iso(c.s.serviceNow(c.t.entry.IdentityKey())) }

// credentialAccepted notes that an answer took the credential.
func (c *call) credentialAccepted() {
	c.st.CredentialAcceptedAt = c.now()
	c.s.writeState(c.t.entry.IdentityKey(), c.st)
}

// refused ends a record locally: it can never be accepted.
func (c *call) refused(warning string) time.Duration {
	c.p.State, c.p.Warning = hosted.StateRefused, warning
	_ = c.s.save(c.p)
	return done
}

// credentialRefused decides it, with the destination read again
// from disk: a new credential (a re-pair landed meanwhile) is tried at
// once, by the next step, which reads the entry again; "pair again" only
// when the entry still names the same file and that file still holds the
// credential the request carried. Anything else (the entry names another
// file that holds the same credential, or one that cannot be read yet) is
// tried again after a backoff, never in a tight loop.
func (c *call) credentialRefused(code hosted.Code) time.Duration {
	cur, ok, err := c.s.targetFor(c.t.entry.IdentityKey())
	if err != nil {
		return c.s.backoffFor(c.p, 0)
	}
	if !ok {
		// No longer selected: the next step sees it and stops.
		return 0
	}
	if _, sum, err := c.s.credential(cur); err == nil && sum != c.sum {
		return 0
	}
	if cur.entry.CredentialPath(cur.file) != c.t.entry.CredentialPath(c.t.file) {
		c.p.LastError = string(code)
		_ = c.s.save(c.p)
		return c.s.backoffFor(c.p, 0)
	}
	c.st.PairAgain = string(code)
	c.s.writeState(c.t.entry.IdentityKey(), c.st)
	c.p.LastError = string(code) + ": pair again: sudo varlatch admin backup pair"
	_ = c.s.save(c.p)
	return done
}

// codeOf is a failure's code when it is acted on as one.
func codeOf(err error) (hosted.Code, time.Duration, bool) {
	var f *hosted.Failure
	if errors.As(err, &f) && f.Kind == hosted.KindError {
		return f.Code, f.Wait, true
	}
	return "", 0, false
}

func waitOf(err error) time.Duration {
	var f *hosted.Failure
	if errors.As(err, &f) {
		return f.Wait
	}
	return 0
}

// reconcile settles an unanswered announcement: complete with its announceId
// and no version fences the attempt at the service, and the answer decides,
// bound to the bytes.
func (c *call) reconcile() time.Duration {
	ans, err := c.ctl.Complete(c.ctx, c.cred, hosted.CompleteRequest{ArchiveID: c.p.ArchiveID, InstallationID: c.t.entry.InstallationID, AnnounceID: c.p.Announce.ID})
	if code, wait, ok := codeOf(err); ok {
		switch code {
		case hosted.ArchiveUnknown:
			// Fenced, and never accepted: queued again; its next
			// announcement carries a new announceId.
			c.credentialAccepted()
			c.p.Announce, c.p.State, c.p.AcceptedAt, c.p.Uploaded, c.p.PutStarted = nil, hosted.StateQueued, "", nil, ""
			c.p.LastError = ""
			_ = c.s.save(c.p)
			return 0
		case hosted.InvalidCredential, hosted.CredentialRevoked:
			return c.credentialRefused(code)
		}
		return c.s.failed(c.p, err, wait)
	}
	if err != nil {
		return c.s.failed(c.p, err, waitOf(err))
	}
	c.credentialAccepted()
	c.p.Announce.Answered = true
	return c.apply(ans)
}

// apply takes a complete answer (reconciliation's included), only when it
// names this archive's bytes: other bytes under this archive ID mean the
// slot holds another archive there, and the record is refused, never
// announced again (E1 ARCHIVE_CONFLICT).
func (c *call) apply(ans hosted.Answer) time.Duration {
	p := c.p
	if ans.Size != p.Size || ans.SHA256 != p.SHA256 {
		return c.refused("the hosted slot holds other bytes under this archive ID (ARCHIVE_CONFLICT); it is never announced again")
	}
	p.RowAnnounceID = ans.AnnounceID
	// The service answered about the bytes: a PUT that may have started is
	// settled by its answer (upload-again: it holds none). A failed PUT stays
	// noted, its error with it, through pending answers until one settles it:
	// delivered clears it, and upload-again takes the failed upload's backoff
	// before it announces again, so a storage that keeps failing never spends
	// the upload URLs in a loop.
	putFailed := p.PutStarted != "" && p.LastError != ""
	if ans.Status != hosted.StatusPending || !putFailed {
		p.PutStarted, p.LastError = "", ""
	}
	switch ans.Status {
	case hosted.StatusPending:
		if p.AcceptedAt == "" {
			p.AcceptedAt = c.serviceNow()
		}
		p.State = hosted.StatePending
		_ = c.s.save(p)
		return c.s.pendingWait(p, ans.Wait)
	case hosted.StatusDelivered:
		c.s.confirm(c.t, p, ans)
		return 0
	case hosted.StatusUploadAgain:
		if p.AcceptedAt == "" {
			p.AcceptedAt = c.serviceNow()
		}
		p.State, p.Uploaded = hosted.StateAccepted, nil
		if putFailed {
			// The PUT before failed and nothing landed: uploaded again
			// after the backoff a failed upload has, never in a loop
			// with a storage that keeps failing.
			return c.s.failed(p, errors.New("the upload failed, and the storage holds nothing of it (upload-again)"), 0)
		}
		_ = c.s.save(p)
		return 0
	case hosted.StatusAbandoned:
		p.State = hosted.StateAbandoned
		_ = c.s.save(p)
		return done
	}
	return c.s.failed(p, errors.New("an unexpected answer"), 0)
}

// announce asks for an upload URL: a new announceId, noted before it is
// sent. A queued archive is a new acceptance, under the daily cap's
// reservation; an accepted one only needs a new URL.
func (c *call) announce() time.Duration {
	p := c.p
	archive := c.s.archivePath(p.ArchiveID)
	if !present(archive) {
		p.State, p.Warning = hosted.StateLostLocally, "the archive is no longer on this host"
		_ = c.s.save(p)
		return done
	}
	if until, ok := hosted.ParseTimestamp(c.st.NotEntitledUntil); ok && c.s.o.Now().Before(until) {
		return until.Sub(c.s.o.Now())
	}
	if c.t.named && p.State == hosted.StateQueued {
		// A queued archive is not delivered: a delivery the status record
		// still names (a stop after lostAtService's progress write, before
		// it cleared the status record) goes, for older readers.
		if err := backup.ClearDelivery(c.s.dir, p.ArchiveID, c.t.entry.Name); err != nil {
			c.s.o.Log.Warn("backup: cannot remove a lost hosted delivery from the status record", "archiveId", p.ArchiveID, "error", err)
		}
	}
	// meta first: its answer's Date header is the service's clock, which
	// the daily cap's reservation counts in (once a day, and in a new
	// process before anything is decided).
	meta, err := c.s.metaOf(c.ctx, c.t, c.ctl)
	if err != nil {
		return c.s.failed(p, err, waitOf(err))
	}
	if p.State == hosted.StateQueued && p.Operation == nil && p.Priority != hosted.Operator {
		if wait := c.s.capReserved(c.t, p); wait > 0 {
			p.LastError = "deferred: the daily cap's last place is kept for an operator's run"
			_ = c.s.save(p)
			return wait
		}
	}
	if p.Size < meta.MinArchiveBytes {
		return c.refused(fmt.Sprintf("the archive (%d bytes) is under the service's minimum of %d bytes; it was not announced", p.Size, meta.MinArchiveBytes))
	}
	p.Announce = &hosted.Announce{ID: ids.UUID(), Sent: true}
	p.Attempts++
	if c.s.save(p) != nil {
		// Never send an announcement that is not on disk first.
		p.Announce = nil
		return c.s.backoffFor(p, 0)
	}
	c.s.stampWait(p)
	ans, err := c.ctl.Announce(c.ctx, c.cred, hosted.AnnounceRequest{ArchiveID: p.ArchiveID, InstallationID: c.t.entry.InstallationID,
		Size: p.Size, SHA256: p.SHA256, ContentMD5: p.MD5, AnnounceID: p.Announce.ID})
	if code, wait, ok := codeOf(err); ok {
		// An answer: this attempt was not accepted.
		p.Announce.Answered = true
		switch code {
		case hosted.ArchiveConflict:
			return c.refused("the hosted slot holds other bytes under this archive ID (ARCHIVE_CONFLICT); it is never announced again")
		case hosted.SizeOutOfRange:
			return c.refused("the service refused the archive's size (SIZE_OUT_OF_RANGE)")
		case hosted.AnnounceFenced:
			// Discarded: a reconciliation already decided.
			p.Announce = nil
			_ = c.s.save(p)
			return 0
		case hosted.NotEntitled:
			var f *hosted.Failure
			errors.As(err, &f)
			c.st.NotEntitledUntil, c.st.Cutoff = iso(c.s.o.Now().Add(notEntitledWait)), f.Cutoff
			c.s.writeState(c.t.entry.IdentityKey(), c.st)
			p.Announce = nil
			p.LastError = "NOT_ENTITLED"
			_ = c.s.save(p)
			return notEntitledWait
		case hosted.InvalidCredential, hosted.CredentialRevoked:
			p.Announce = nil
			_ = c.s.save(p)
			return c.credentialRefused(code)
		}
		p.Announce = nil
		return c.s.failed(p, err, wait)
	}
	if err != nil {
		// No answer, or one that breaks the contract: the service may
		// have accepted it. Unreconciled until the wait is over.
		p.LastError = failureText(err)
		_ = c.s.save(p)
		return reconcileAfter
	}
	c.credentialAccepted()
	p.Announce.Answered = true
	if p.AcceptedAt == "" {
		p.AcceptedAt = c.serviceNow()
	}
	p.LastError = ""
	switch ans.Status {
	case hosted.StatusPending:
		p.State = hosted.StatePending
		_ = c.s.save(p)
		return c.s.pendingWait(p, ans.Wait)
	case hosted.StatusDelivered:
		c.s.confirm(c.t, p, ans)
		return 0
	}
	p.State, p.RetryWindowEndsAt, p.Uploaded, p.PutStarted = hosted.StateAccepted, ans.RetryWindowEndsAt, nil, ""
	store, err := c.s.storage(c.t)
	if err != nil {
		return c.s.failed(p, err, 0)
	}
	defer store.CloseIdle()
	// Noted before the PUT goes out (the crash-recovery order): from here
	// the storage may hold the bytes before anything else is written, and
	// a restart asks the service (complete, without a version) before it
	// uploads again.
	p.PutStarted = p.Announce.ID
	if c.s.save(p) != nil {
		// Never a PUT that is not on disk first.
		p.PutStarted = ""
		return c.s.backoffFor(p, 0)
	}
	c.s.crashPoint("put-noted")
	var version string
	upload := func(ctx context.Context) {
		version, err = store.Upload(ctx, ans.URL, ans.Headers, archive, p.Size, p.MD5)
		c.s.crashPoint("upload-returned")
	}
	if c.follow == nil {
		// A run's own: within its reserve, under the run lock.
		upload(c.ctx)
	} else {
		// The follow-up's: without the run lock, so a scheduled run never
		// cancels it. Its outcome is recorded only on the record as it is
		// now, when that is still this attempt's.
		id, attempts := p.Announce.ID, p.Attempts
		if !c.follow.unlocked(c.t.entry.IdentityKey(), c.s.recordPath(p), upload) {
			c.follow.stale = true
			return time.Second
		}
		q, rerr := hosted.ReadProgress(c.s.recordPath(p))
		if rerr != nil || q == nil || q.State != hosted.StateAccepted || q.Announce == nil || q.Announce.ID != id || q.Attempts != attempts || q.PutStarted != id {
			c.follow.stale = true
			return time.Second
		}
		*p = *q
	}
	if err != nil && hosted.NotSent(err) {
		// Nothing went out: the storage holds none of it, and the next
		// attempt announces again for a new URL.
		p.PutStarted = ""
		return c.s.failed(p, err, 0)
	}
	if err != nil {
		// No version came back (no answer, a proxy's 502 after the storage's
		// 200, a 2xx naming none, a stall, a stop): the storage may hold the
		// bytes. PutStarted stays: the next step asks the service with a
		// complete without a version, at once; only its upload-again leads to
		// another PUT (conformance).
		p.LastError = failureText(err)
		if c.s.save(p) != nil {
			return c.s.backoffFor(p, 0)
		}
		return 0
	}
	p.State, p.Uploaded, p.PutStarted = hosted.StateUploaded, &hosted.Uploaded{VersionID: version, At: c.now()}, ""
	_ = c.s.save(p)
	c.s.resetBackoff(p)
	return 0
}

// complete asks the service to complete an uploaded or pending archive,
// or an accepted one whose PUT may have started, without a version (the
// service then looks for it).
func (c *call) complete() time.Duration {
	req := hosted.CompleteRequest{ArchiveID: c.p.ArchiveID, InstallationID: c.t.entry.InstallationID}
	if c.p.Uploaded != nil {
		req.VersionID = c.p.Uploaded.VersionID
	}
	ans, err := c.ctl.Complete(c.ctx, c.cred, req)
	if code, wait, ok := codeOf(err); ok {
		switch code {
		case hosted.ArchiveUnknown:
			return c.s.lostAtService(c.t, c.p)
		case hosted.InvalidCredential, hosted.CredentialRevoked:
			return c.credentialRefused(code)
		}
		return c.s.failed(c.p, err, wait)
	}
	if err != nil {
		return c.s.failed(c.p, err, waitOf(err))
	}
	c.credentialAccepted()
	return c.apply(ans)
}

// recheck asks the service again about a delivered archive (after a
// re-pair of the same slot): a row it no longer has
// is not kept as delivered.
func (c *call) recheck() time.Duration {
	if c.s.serviceTimeSeen(c.p.Identity()) && c.s.retentionOver(c.p) {
		// Its retention ended, by the service's own clock seen in this
		// process: not asked about (retentionOver). Without that clock (the
		// host's, or an offset saved earlier), it is asked: the answer
		// brings the service's time, and lostAtService checks it again.
		c.p.Recheck = false
		_ = c.s.save(c.p)
		return done
	}
	ans, err := c.ctl.Complete(c.ctx, c.cred, hosted.CompleteRequest{ArchiveID: c.p.ArchiveID, InstallationID: c.t.entry.InstallationID})
	if code, wait, ok := codeOf(err); ok {
		switch code {
		case hosted.ArchiveUnknown:
			return c.s.lostAtService(c.t, c.p)
		case hosted.InvalidCredential, hosted.CredentialRevoked:
			return c.credentialRefused(code)
		}
		return c.s.failed(c.p, err, wait)
	}
	if err != nil {
		return c.s.failed(c.p, err, waitOf(err))
	}
	c.credentialAccepted()
	c.p.Recheck = false
	if ans.Status == hosted.StatusDelivered && ans.Size == c.p.Size && ans.SHA256 == c.p.SHA256 && c.p.Confirmed != nil && ans.VersionID == c.p.Confirmed.VersionID {
		_ = c.s.save(c.p)
		return done
	}
	return c.apply(ans)
}

// report sends the Delivery Report of a delivered archive.
func (c *call) report() time.Duration {
	r, err := c.s.buildReport(c.t, c.p)
	if err != nil {
		return c.s.failed(c.p, err, 0)
	}
	err = c.ctl.SendReport(c.ctx, c.cred, r)
	if code, wait, ok := codeOf(err); ok {
		switch code {
		case hosted.ArchiveUnknown:
			return c.s.lostAtService(c.t, c.p)
		case hosted.InvalidCredential, hosted.CredentialRevoked:
			return c.credentialRefused(code)
		}
		return c.s.failed(c.p, err, wait)
	}
	if err != nil {
		return c.s.failed(c.p, err, waitOf(err))
	}
	c.credentialAccepted()
	c.p.Reported = true
	_ = c.s.save(c.p)
	c.s.resetBackoff(c.p)
	return done
}

// lostAtService takes a confirmed delivery the service no longer knows:
// never kept as delivered. With the archive still on the host it is
// queued again (held, announced with a new announceId); without, it is
// lost at the service. The progress record goes first: it is the hold
// (retention keeps a queued archive) and status's one source of a hosted
// delivery (StatusAdjust), so a stop after it leaves the archive held and
// shown undelivered. Only then, for the named destination, the status
// record's cached delivery goes (for older readers); a stop before that
// is completed by the next announce (or stays only in that cache, which
// status ignores, when the archive is gone).
//
// A delivery whose retention ended (retentionOver) is neither: the service
// may forget it then. It stays delivered, asked about no more (no recheck,
// no report).
func (s *Service) lostAtService(t target, p *hosted.Progress) time.Duration {
	if s.retentionOver(p) {
		p.Recheck, p.Reported = false, true
		p.LastError = "the service no longer knows this archive (ARCHIVE_UNKNOWN); its retention ended at " + p.Confirmed.RetainUntil
		if err := s.save(p); err != nil {
			return s.backoffFor(p, 0)
		}
		return done
	}
	next := time.Duration(0)
	if present(s.archivePath(p.ArchiveID)) {
		p.State, p.Announce, p.Confirmed, p.Uploaded, p.AcceptedAt, p.PutStarted = hosted.StateQueued, nil, nil, nil, "", ""
		p.Reported, p.Recheck, p.Remote = false, false, nil
		p.LastError = "the service no longer has this archive (ARCHIVE_UNKNOWN); it is delivered again"
	} else {
		p.State, p.Warning = hosted.StateLostAtService, "the service no longer has this archive, and it is not on this host: it has no hosted copy"
		p.Recheck = false
		next = done
		s.o.Log.Warn("backup: a hosted delivery is lost: the service no longer has the archive, and it is not on this host", "archiveId", p.ArchiveID, "destination", t.entry.Name)
	}
	if err := s.save(p); err != nil {
		// Not recorded: the status record keeps its delivery too, and the
		// next step asks again.
		return s.backoffFor(p, 0)
	}
	s.crashPoint("lost-saved")
	if t.named {
		if err := backup.ClearDelivery(s.dir, p.ArchiveID, t.entry.Name); err != nil {
			s.o.Log.Warn("backup: cannot remove a lost hosted delivery from the status record", "archiveId", p.ArchiveID, "error", err)
		}
	}
	return next
}

// confirm records a delivery the service confirmed: the host's clock at
// the confirmation, the older routine archives it supersedes skipped,
// and, for the named destination, the status record's delivery.
func (s *Service) confirm(t target, p *hosted.Progress, ans hosted.Answer) {
	now := iso(s.o.Now())
	// The status record first: status shows its delivery only once this
	// progress record says delivered (hostedDelivery), so a stop between
	// the two shows none, and the next step confirms again.
	if t.named {
		if rec, err := backup.ReadStatusRecord(s.dir, p.ArchiveID); err == nil {
			rec.Delivery = &backup.Delivery{Destination: t.entry.Name, UploadedAt: now}
			if err := backup.SaveStatus(s.dir, rec); err != nil {
				s.o.Log.Warn("backup: cannot record the hosted delivery in the status record", "archiveId", p.ArchiveID, "error", err)
			}
		}
	}
	p.State, p.Recheck, p.Reported = hosted.StateDelivered, false, false
	p.Confirmed = &hosted.Confirmed{VersionID: ans.VersionID, RetainUntil: ans.RetainUntil, DeliveredAt: ans.DeliveredAt, ConfirmedAt: now}
	p.LastError = ""
	if s.save(p) == nil {
		s.confirmedNow(p)
	}
	s.resetBackoff(p)
	if records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), p.Identity()); err == nil {
		for _, older := range records {
			if older.ArchiveID == p.ArchiveID || older.State != hosted.StateQueued || older.Unreconciled() || older.Operation != nil ||
				older.AcceptedAt != "" || older.CreatedAt >= p.CreatedAt {
				continue
			}
			older.State, older.Warning = hosted.StateSkipped, "a newer archive was delivered first"
			_ = s.save(older)
		}
	}
}

// confirmedNow notes when this process recorded p's confirmation.
func (s *Service) confirmedNow(p *hosted.Progress) {
	now := time.Now()
	e := s.eng()
	e.mu.Lock()
	defer e.mu.Unlock()
	for path, c := range e.confirmed {
		if now.Sub(c.at) > confirmedKept {
			delete(e.confirmed, path)
		}
	}
	e.confirmed[s.recordPath(p)] = confirmedAt{versionID: p.Confirmed.VersionID, at: now}
}

// confirmedBefore is whether the confirmation c of the record at path was
// recorded before deadline: by the moment this process recorded it, whoever
// reads it and whenever. One it did not record (or no longer remembers)
// counts as recorded when it is read, now.
func (s *Service) confirmedBefore(path string, c *hosted.Confirmed, deadline time.Time) bool {
	e := s.eng()
	e.mu.Lock()
	at, ok := e.confirmed[path]
	e.mu.Unlock()
	if ok && at.versionID == c.VersionID {
		return at.at.Before(deadline)
	}
	return time.Now().Before(deadline)
}

// hostedDelivery adjusts status (backup.ReadStatusAdjusted) to the
// hosted destinations' progress records, the one source of truth of a
// hosted delivery (hosted.NamedStatusAdjust): each destination's delivery
// is derived from its own records alone, from the destinations file the
// running selection names (never through targets: one entry that cannot
// be read, such as an invalid additional one, never keeps a stale cached
// delivery of another showing). Delivered when the archive's record is
// delivered and confirmed, whatever the status record caches; not
// delivered otherwise, lost at the service and a missing or unreadable
// record included.
func (s *Service) hostedDelivery() func(*backup.StatusRecord) {
	file, name := s.Selection()
	return hosted.NamedStatusAdjust(s.dir, file, name)
}

// lostWarnings are status's warnings of every hosted delivery lost at the
// service (hosted.LostWarnings): the archive has no hosted copy, and none
// on this host; of the progress records that cannot be read; and of an
// unfinished unpair (hosted.UnfinishedUnpair).
func (s *Service) lostWarnings() []string {
	file, _ := s.Selection()
	out := hosted.LostWarnings(s.dir, file)
	if err := s.cloudProblem(); err != nil {
		out = append(out, err.Error())
	}
	if dir := s.stateDir(file); file != "" || s.o.ConfigDir != "" {
		if w := hosted.UnfinishedUnpair(dir); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// capReserved is how long a routine archive waits to keep the daily cap's
// last place for an operator's run: while any record of this destination
// shows an acceptance in the last 24 hours and 15 minutes (reserveWindow), or
// an unreconciled announcement (which may be one). Acceptances are recorded,
// and the window counted, in the service's time (serviceNow), as the service
// counts them: a step of the host's clock neither stretches the window nor
// ages an acceptance out early, and the margin errs toward keeping the place
// when the estimate is off by minutes.
func (s *Service) capReserved(t target, p *hosted.Progress) time.Duration {
	records, _, err := hosted.ListProgress(filepath.Join(s.dir, Dir), t.entry.IdentityKey())
	if err != nil {
		return time.Hour
	}
	now := s.serviceNow(t.entry.IdentityKey())
	var wait time.Duration
	for _, r := range records {
		if r.ArchiveID == p.ArchiveID {
			continue
		}
		if r.Unreconciled() {
			wait = max(wait, reconcileAfter)
			continue
		}
		// An acceptance dated ahead of this estimate (a Date header ahead
		// of the one before) keeps the place for at most a full window.
		if at, ok := hosted.ParseTimestamp(r.AcceptedAt); ok && now.Sub(at) < reserveWindow {
			wait = max(wait, min(at.Add(reserveWindow).Sub(now), reserveWindow))
		}
	}
	return wait
}

// metaOf is GET /v1/meta for t, at most once a day (and once per run).
func (s *Service) metaOf(ctx context.Context, t target, ctl *hosted.Control) (hosted.Meta, error) {
	e := s.eng()
	key := t.entry.IdentityKey()
	e.mu.Lock()
	m, ok := e.meta[key]
	e.mu.Unlock()
	if ok && s.mono()-m.at < metaFresh {
		return m.meta, nil
	}
	meta, err := ctl.Meta(ctx)
	if err != nil {
		return meta, err
	}
	e.mu.Lock()
	e.meta[key] = metaAt{meta: meta, at: s.mono()}
	e.mu.Unlock()
	return meta, nil
}

// buildReport is the Delivery Report v1, from the status record and the
// progress record only. A remote check is sent only when it is this
// destination's, of the exact version confirmed and the archive's SHA-256.
func (s *Service) buildReport(t target, p *hosted.Progress) (hosted.Report, error) {
	rec, err := backup.ReadStatusRecord(s.dir, p.ArchiveID)
	if err != nil {
		return hosted.Report{}, err
	}
	r := hosted.Report{ReportVersion: 1, ArchiveID: p.ArchiveID, InstallationID: t.entry.InstallationID, CreatedAt: rec.CreatedAt,
		Release: rec.Release, RequiredKeyVersions: rec.RequiredKeyVersions}
	if v := rec.Verification; v != nil {
		r.LocalVerification = &hosted.ReportCheck{Integrity: v.Integrity, Compatibility: v.Compatibility, KeyMatch: v.KeyMatch, TargetRelease: v.TargetRelease, CheckedAt: v.CheckedAt}
	}
	if rc := p.Remote; rc != nil && p.Confirmed != nil && rc.VersionID == p.Confirmed.VersionID && rc.SHA256 == p.SHA256 {
		r.RemoteVerification = &hosted.ReportCheck{Integrity: rc.Integrity, Compatibility: rc.Compatibility, KeyMatch: rc.KeyMatch, TargetRelease: rc.TargetRelease, CheckedAt: rc.CheckedAt}
	}
	if c := rec.Capture; c != nil {
		r.Capture = &hosted.ReportCapture{Mode: c.Mode, SnapshotHeldMs: c.SnapshotHeldMs, DumpMs: c.DumpMs, DumpBytes: c.DumpBytes}
	}
	if u := p.Uploaded; u != nil {
		r.InstallationDelivery = &hosted.ReportDelivered{UploadedAt: u.At, VersionID: u.VersionID}
	}
	return r, nil
}

// RecordHostedCheck records a retrieval and restore check of a hosted copy
// ("Provenance"): against the destination it read, the exact version
// confirmed and the archive's SHA-256, or not at all. The report is sent
// again with it. It takes the run lock, as every write of a progress record
// does, and reads the record under it: never a stale copy written back over a
// step's.
func (s *Service) RecordHostedCheck(ctx context.Context, identityKey, archiveID string, rc hosted.RemoteCheck) error {
	unlock, err := s.lockRuns(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(s.dir, Dir), archiveID, identityKey))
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
	return s.save(p)
}

// deliverRun delivers a run's archive to every hosted destination of the
// selection ("Delivery in a run"): the queued record first, then meta, one
// paced pass for SHA-256 and MD5, then the steps within the reserve; on
// pending it waits once if the hint fits. The daemon's follow-up does the
// rest. A run stopped between the record and the hash leaves an unhashed
// record, which the follow-up hashes (step).
func (s *Service) deliverRun(ctx context.Context, archiveID, createdAt, archive string, o RunOptions) ([]HostedResult, error) {
	targets, err := s.targets()
	if err != nil {
		return nil, err
	}
	var out []HostedResult
	var sums *hosted.Sums
	for _, t := range targets {
		p := &hosted.Progress{ArchiveID: archiveID, Endpoint: t.entry.Origin(), InstallationRef: t.entry.InstallationRef, CreatedAt: createdAt,
			State: hosted.StateQueued, Priority: hosted.Routine, Operation: o.Operation}
		if o.Operator {
			p.Priority = hosted.Operator
		}
		key := t.entry.IdentityKey()
		res := HostedResult{Destination: t.entry.Name, Named: t.named, State: hosted.StateQueued}
		// add reports res with the destination's state as it is now: one that
		// needs pairing again is not followed up.
		add := func() {
			res.PairAgain = s.readState(key).PairAgain != ""
			out = append(out, res)
		}
		if err := s.save(p); err != nil {
			res.Error = err.Error()
			add()
			continue
		}
		// On disk: an unhashed record is hashed by the follow-up (step).
		res.Recorded = true
		if o.QueueAdditional && !t.named {
			res.Error = "queued: varlatchd delivers it in the background while it runs"
			add()
			continue
		}
		if sums == nil {
			got, err := hosted.HashFile(archive, s.pace(ctx, time.Now()))
			if err != nil {
				res.Error = err.Error()
				add()
				continue
			}
			sums = &got
		}
		p.Size, p.SHA256, p.MD5 = sums.Size, sums.SHA256, sums.MD5
		_ = s.save(p)
		if s.uploading() {
			// The follow-up's upload is under way: never restarted for this
			// run, which queues its own delivery behind it for the follow-up.
			res.Error = "queued behind a hosted upload under way; varlatchd's follow-up delivers it next"
			add()
			continue
		}
		s.deliverOwn(ctx, key, p)
		res.State, res.Error = p.State, p.LastError
		if p.Warning != "" {
			res.Error = p.Warning
		}
		add()
	}
	return out, nil
}

// deliverOwn steps a run's own record within the reserve. Every step gets
// a context that ends with the reserve, so a transfer still under way then
// stops there and the record stays to be retried. The run waits only
// here: once on pending if the hint fits, and for its own unreconciled
// announcement; a failure's backoff is the follow-up's. The wait the last
// step asked for is the follow-up's (schedule).
func (s *Service) deliverOwn(ctx context.Context, key string, p *hosted.Progress) {
	reserve := s.o.Hosted.Reserve
	if reserve == 0 {
		reserve = runReserve
	}
	// A budgeted run's (RunOptions.Budget): what is left of it.
	if dl, ok := ctx.Deadline(); ok {
		reserve = max(min(reserve, time.Until(dl)), 0)
	}
	deadline := s.mono() + reserve
	rctx, cancel := context.WithTimeout(ctx, reserve)
	defer cancel()
	waitedPending, waitedReconcile := false, false
	next := time.Duration(0)
	for steps := 0; steps < maxRunSteps && rctx.Err() == nil; steps++ {
		next = s.step(rctx, key, p)
		if next == done {
			break
		}
		if next == 0 {
			continue
		}
		wait := false
		switch {
		case p.State == hosted.StatePending && !waitedPending:
			waitedPending, wait = true, true
		case p.Unreconciled() && !waitedReconcile:
			waitedReconcile, wait = true, true
		}
		if !wait || s.mono()+next > deadline || s.sleep(rctx, next) != nil {
			break
		}
		next = 0
	}
	if next == 0 && rctx.Err() != nil {
		// Stopped at the reserve: the follow-up takes it up after a
		// second, not at once beside the run's own end.
		next = time.Second
	}
	s.schedule(p, next)
}

// DeliveryLoop is the follow-up: it works through the hosted records the runs
// left, one at a time, never beside a run (it takes the run lock for each),
// until ctx ends.
func (s *Service) DeliveryLoop(ctx context.Context) {
	e := s.eng()
	for {
		wait := s.followUp(ctx)
		t := time.NewTimer(min(max(wait, time.Second), followUpTick))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-e.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// followUp steps every record that is due, in order, and says how
// long until the next one is. The order comes from one listing; each
// record is read again under the run lock before it is acted on, so what
// an earlier step wrote (a confirmation that skipped it) is what counts.
// It stops when someone wants the run lock.
func (s *Service) followUp(ctx context.Context) time.Duration {
	targets, err := s.targets()
	if err != nil {
		return followUpTick
	}
	next := followUpTick
	for _, t := range targets {
		key := t.entry.IdentityKey()
		records, bad, err := hosted.ListProgress(filepath.Join(s.dir, Dir), key)
		if err != nil {
			continue
		}
		for _, name := range bad {
			s.o.Log.Warn("backup: a hosted progress record cannot be read; its archive is held", "file", name)
		}
		slices.SortStableFunc(records, workOrder)
		for _, listed := range records {
			if ctx.Err() != nil {
				return next
			}
			if !needsWork(listed) {
				continue
			}
			wait, ok := s.followOne(ctx, key, s.recordPath(listed))
			if !ok {
				// A run (or another holder) has the lock: look again later.
				return followUpTick
			}
			if wait != done {
				next = min(next, wait)
			}
		}
	}
	return next
}

// followOne takes the run lock, reads the record again under it, and
// steps it when it is due. ok is false when the lock is not to be had.
func (s *Service) followOne(ctx context.Context, key, path string) (time.Duration, bool) {
	f, ok := s.lockFollow(ctx)
	if !ok {
		return 0, false
	}
	defer f.release()
	p, err := hosted.ReadProgress(path)
	if err != nil || p == nil {
		return done, true
	}
	if left := s.dueIn(p); left > 0 {
		return left, true
	}
	wait := s.stepWith(f.ctx, key, p, f)
	if f.stale {
		// The record changed while its upload ran without the lock: what
		// is on disk stands, and is looked at again.
		return wait, true
	}
	s.schedule(p, wait)
	return wait, true
}

// workOrder is the follow-up's order: operator archives first;
// unreconciled announcements before anything else is decided; accepted
// and uploaded by the soonest end of their retry window; pending; then
// queued, newest first; reports and rechecks last.
func workOrder(a, b *hosted.Progress) int {
	rank := func(p *hosted.Progress) int {
		switch {
		case p.Unreconciled():
			return 0
		case p.State == hosted.StateAccepted || p.State == hosted.StateUploaded:
			return 1
		case p.State == hosted.StatePending:
			return 2
		case p.State == hosted.StateQueued:
			return 3
		}
		return 4
	}
	if pa, pb := a.Priority == hosted.Operator, b.Priority == hosted.Operator; pa != pb {
		if pa {
			return -1
		}
		return 1
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra - rb
	}
	if rank(a) == 1 {
		return strings.Compare(a.RetryWindowEndsAt, b.RetryWindowEndsAt)
	}
	return strings.Compare(b.CreatedAt, a.CreatedAt)
}
