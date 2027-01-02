// SPDX-License-Identifier: AGPL-3.0-or-later

// Package watcher is varlatchd's client of the offline watcher (ADR-0072
// Decisions 1, 6 and 7): a beat every 5 minutes while the installation is
// ready, from its own goroutine, through the watcher's own transport, so
// an unreachable watcher never slows request handling; and what the host
// shows of it: the daemon's own facts (readiness, what it sent, when a
// beat was last accepted) apart from what the watcher said (watching,
// suspended, stopped, pair again).
package watcher

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// The cadence (Decision 1): a scheduled beat every watch.BeatInterval,
// ±10%, or the next the watcher answered (clamped), on a monotonic
// deadline counted from when the cycle's scheduled beat was sent; after a
// failure, a retry every RetryInterval inside that cadence (never past
// the next scheduled beat, never before a wait the watcher asked for).
// Unwatched is how long without an accepted beat makes the host "not
// being watched".
const (
	RetryInterval = 60 * time.Second
	// MinSpacing is the least time between two sends: the watcher
	// service's 30-second gate and a margin.
	MinSpacing = 35 * time.Second
	Unwatched  = 15 * time.Minute
	jitter     = 0.10
)

// Options are a Service's. Ready, Held and InstallationID are the
// daemon's; the rest have defaults.
type Options struct {
	// StateDir is the data directory: the "pair again" record is kept
	// there, and the credential file is never read from under it.
	StateDir string
	// ServiceGID is the service's group, for the credential file's mode
	// check; -1 for none.
	ServiceGID int
	// Ready is whether the installation is ready (backend.Ready: the
	// schema, the Root KEK's canary, the installation): no beat otherwise.
	Ready func(context.Context) bool
	// Held is whether the installation is held (restored, not resumed).
	Held func() bool
	// InstallationID is the installation's ID.
	InstallationID func(context.Context) (string, error)
	// HTTP makes the watcher's client (outbound.WatcherClient by default).
	HTTP func() *http.Client
	Log  *slog.Logger
	// Now is the wall clock, shown only; Elapsed is the monotonic time
	// since the service began, which every interval is measured in.
	Now     func() time.Time
	Elapsed func() time.Duration
	// Jitter is a number in [0, 1).
	Jitter func() float64
	// Record, when set, records an installation-level audit event (the
	// daemon's audit.Record); nil records none (audit.go).
	Record func(context.Context, Event) error
}

// Coverage is what the host says of its watching, apart from whether its
// beats are accepted.
type Coverage string

const (
	// CoverageUnknown: no beat of this configuration accepted yet.
	CoverageUnknown Coverage = "unknown"
	// CoverageWatched: the last accepted answer said watching, within
	// Unwatched.
	CoverageWatched Coverage = "watched"
	// CoverageSuspended: the last accepted answer said suspended.
	CoverageSuspended Coverage = "suspended"
	// CoverageNotWatched: off, stopped, pair again, another installation,
	// a credential that cannot be used, or no beat accepted for
	// Unwatched.
	CoverageNotWatched Coverage = "not watched"
)

// Service is the beat loop and its state.
type Service struct {
	o   Options
	run string

	// cfgMu serializes Configure.
	cfgMu sync.Mutex
	// sendMu is held through a tick, from its snapshot to its last
	// record. Configure ends the current generation first (under mu: its
	// results are dropped from then on), cancels its context (a beat in
	// flight ends), then takes sendMu (drains it): once Configure returns,
	// no beat of an earlier configuration is sent, and none is recorded.
	sendMu sync.Mutex

	mu sync.Mutex
	// gen numbers the configurations; a result of another generation is
	// dropped (fence).
	gen    uint64
	cfg    *config.Watcher
	client *watch.Client
	// ctx ends when the configuration is replaced.
	ctx    context.Context
	cancel context.CancelFunc
	st     state
	sch    schedule
	// persisted is the "pair again" record as last written or read, nil
	// when none is known on disk: a record is written again until a write
	// succeeds.
	persisted *stateRecord
	// switching is set while Configure drains the replaced generation: no
	// beat starts.
	switching bool
	// afterAnswer, when set (tests), runs when a beat's answer is in hand,
	// before any record of it.
	afterAnswer func()
	// auditMu serializes observe (audit.go). committed is the record of
	// the events recorded, checkpoint what the audit file holds, pending
	// the transitions not recorded yet, in order; auditLoaded is set once
	// the file was read.
	auditMu     sync.Mutex
	auditLoaded bool
	committed   auditRecord
	checkpoint  auditRecord
	pending     []step
	// wake makes the loop look again (a new configuration).
	wake chan struct{}
}

// schedule is the loop's deadlines, in elapsed time.
type schedule struct {
	// next is the next scheduled beat's deadline.
	next time.Duration
	// retry is a failed beat's retry, 0 for none.
	retry time.Duration
	// notBefore is a wait the watcher asked for, 0 for none.
	notBefore time.Duration
	// cycle is when the current cycle's scheduled beat was sent, and
	// factor its jitter: an answered next counts from it.
	cycle  time.Duration
	factor float64
	// earliest is the earliest permitted send: the last actual send plus
	// MinSpacing, kept across configurations; 0 before the first send.
	earliest time.Duration
}

// state is the service's facts; Status is their snapshot.
type state struct {
	// ready, held: the last readiness and hold seen.
	ready, held bool
	// sent, accepted: when a beat was last sent and accepted (elapsed and
	// wall); acceptedAny is whether one was accepted at all.
	sentAt, acceptedAt         time.Duration
	sentWall, acceptedWall     time.Time
	sentAny, acceptedAny       bool
	since                      time.Duration // when this configuration began
	answer                     watch.BeatAnswer
	lastErr                    string
	pairAgain                  watch.Code
	pairAgainSince             time.Time
	mismatch                   bool
	credentialProblem, modeWhy string
	// fingerprint and generation are the credential's, as last read in
	// this configuration ("" before any read succeeded).
	fingerprint string
	generation  int64
}

// New is a service, off until Configure names a watcher.
func New(o Options) (*Service, error) {
	if o.Ready == nil || o.Held == nil || o.InstallationID == nil {
		return nil, errors.New("watcher: Ready, Held and InstallationID are required")
	}
	if o.HTTP == nil {
		o.HTTP = func() *http.Client { return outbound.WatcherClient(outbound.WatcherOptions{}) }
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Elapsed == nil {
		start := time.Now()
		o.Elapsed = func() time.Duration { return time.Since(start) }
	}
	if o.Jitter == nil {
		o.Jitter = rand.Float64
	}
	run, err := watch.NewRun()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{o: o, run: run, wake: make(chan struct{}, 1), ctx: ctx, cancel: cancel}, nil
}

// Configure sets the watcher (nil: off), from varlatchd.conf at start or
// after pair or unpair. A beat of the earlier configuration in flight is
// cancelled and waited for, and its result dropped; the new one begins a
// new watching period and beats at once.
func (s *Service) Configure(w *config.Watcher) error {
	var client *watch.Client
	if w != nil {
		c, err := watch.NewClient(w.Endpoint, s.o.HTTP(), s.o.Now)
		if err != nil {
			return err
		}
		client = c
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	// The replaced generation is dead before anything else: a beat that
	// already holds its answer checks its generation under mu before every
	// record, so from here it writes and logs nothing; then it is cancelled
	// and drained.
	s.mu.Lock()
	s.gen++
	s.switching = true
	cancelOld := s.cancel
	s.mu.Unlock()
	cancelOld()
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.switching = false
	s.cfg, s.client, s.ctx, s.cancel = w, client, ctx, cancel
	now := s.o.Elapsed()
	s.st = state{since: now}
	s.sch = schedule{next: now, earliest: s.sch.earliest}
	s.persisted = nil
	if w != nil {
		// The file's checks from the start, ready or not: doctor names a
		// credential that cannot be used while the installation waits for its
		// key.
		if c, why, err := ReadCredential(w.CredentialFile, w.Endpoint, s.o.ServiceGID, s.o.StateDir); err == nil {
			s.st.fingerprint, s.st.generation, s.st.modeWhy = c.fingerprint(), c.Generation, why
		} else {
			s.st.credentialProblem = err.Error()
		}
	}
	s.loadState()
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// loadState reads the "pair again" record for the configured credential:
// kept across a restart; a record for another credential (a new pairing)
// is removed. Called with mu held.
func (s *Service) loadState() {
	if s.cfg == nil || s.o.StateDir == "" {
		return
	}
	r := readState(s.o.StateDir)
	if r == nil {
		return
	}
	c, _, err := ReadCredential(s.cfg.CredentialFile, s.cfg.Endpoint, s.o.ServiceGID, s.o.StateDir)
	if err != nil || c.fingerprint() != r.Credential {
		if err == nil {
			_ = removeState(s.o.StateDir)
		}
		return
	}
	since, _ := time.Parse(time.RFC3339, r.Since)
	s.st.pairAgain, s.st.pairAgainSince = r.Code, since
	s.persisted = r
}

// Run beats until ctx ends. The configuration's wake from before it began
// is taken here, once: the first tick beats for it.
func (s *Service) Run(ctx context.Context) {
	select {
	case <-s.wake:
	default:
	}
	for {
		wait := s.Tick(ctx)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-s.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// Tick is one turn of the loop: a beat when one is due (the scheduled
// beat, or a retry inside its cadence), the watcher is on and the
// installation is ready; then the audit events of what changed. It
// returns how long until the next beat is due, or sooner, when the
// coverage would change by then (no accepted beat for Unwatched).
func (s *Service) Tick(ctx context.Context) time.Duration {
	wait := s.tick(ctx)
	s.observe(ctx)
	if d, ok := s.untilUnwatched(); ok && d < wait {
		return d
	}
	return wait
}

// untilUnwatched is how long until Unwatched passes without an accepted
// beat, false when the coverage would not change then.
func (s *Service) untilUnwatched() (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil {
		return 0, false
	}
	last := s.st.since
	if s.st.acceptedAny {
		last = s.st.acceptedAt
	}
	d := last + Unwatched - s.o.Elapsed()
	return max(d, 0), d > 0
}

// tick is Tick's beat.
func (s *Service) tick(ctx context.Context) time.Duration {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	s.mu.Lock()
	gen, cfg, client, cctx := s.gen, s.cfg, s.client, s.ctx
	if cfg == nil || s.switching {
		// Configure wakes the loop when it is done.
		s.mu.Unlock()
		return watch.BeatInterval
	}
	now := s.o.Elapsed()
	if due := s.dueLocked(); now < due {
		s.mu.Unlock()
		return due - now
	}
	if now >= s.sch.next {
		// The scheduled beat: the cycle's deadline counts from its send,
		// however long the answer takes.
		s.sch.cycle, s.sch.factor = now, 1-jitter+2*jitter*s.o.Jitter()
		s.sch.next = now + scale(watch.BeatInterval, s.sch.factor)
	}
	s.sch.retry = 0
	s.mu.Unlock()

	// Ended with the loop, or when the configuration is replaced.
	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(cctx, cancel)
	defer stop()
	s.beat(bctx, gen, cfg, client)

	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.dueLocked()-s.o.Elapsed(), 0)
}

// dueLocked is when the next beat is due: the scheduled one or an earlier
// retry, not before a wait the watcher asked for nor the earliest permitted
// send. A retry within MinSpacing of the scheduled beat is merged into it:
// one send serves both. A deadline in the past waits for the earliest
// permitted send, so there is never a burst. Called with mu held.
func (s *Service) dueLocked() time.Duration {
	at := s.sch.next
	if s.sch.retry > 0 && s.sch.retry < at-MinSpacing {
		at = s.sch.retry
	}
	return max(at, s.sch.notBefore, s.sch.earliest)
}

// beat is one attempt of generation gen; every record it makes is fenced
// on gen.
func (s *Service) beat(ctx context.Context, gen uint64, cfg *config.Watcher, client *watch.Client) {
	ready := s.o.Ready(ctx)
	held := s.o.Held()
	changed := false
	// The credential file's checks are refreshed at every turn, ready or not;
	// only sending waits for readiness.
	cred, why, err := ReadCredential(cfg.CredentialFile, cfg.Endpoint, s.o.ServiceGID, s.o.StateDir)
	s.update(gen, func(st *state, _ *schedule) {
		changed = st.ready != ready
		st.ready, st.held = ready, held
		if err != nil {
			st.credentialProblem = err.Error()
		} else {
			st.credentialProblem, st.modeWhy = "", why
		}
	})
	if !ready {
		if changed {
			s.o.Log.Info("watcher: the installation is not ready; no beat is sent", "purpose", outbound.Watcher)
		}
		s.retryIn(gen, 0)
		return
	}
	if err != nil {
		// Until the scheduled beat: a file is fixed by hand or by pair.
		s.fail(gen, nil, err)
		return
	}
	id, err := s.o.InstallationID(ctx)
	if err != nil || id == "" {
		s.fail(gen, nil, errors.New("the installation's ID could not be read"))
		s.retryIn(gen, 0)
		return
	}
	if !s.update(gen, func(st *state, sch *schedule) {
		st.credentialProblem, st.modeWhy = "", why
		st.fingerprint, st.generation = cred.fingerprint(), cred.Generation
		st.sentAt, st.sentWall, st.sentAny = s.o.Elapsed(), s.o.Now(), true
		sch.earliest = st.sentAt + MinSpacing
	}) {
		return
	}
	if why != "" {
		s.o.Log.Warn("watcher: "+why, "purpose", outbound.Watcher)
	}
	answer, err := client.Beat(ctx, cred.WatcherCredential, watch.Beat{InstallationID: id, Run: s.run, Held: held})
	if s.afterAnswer != nil {
		s.afterAnswer()
	}
	if err != nil {
		s.beatFailed(gen, cred, err)
		return
	}
	s.accepted(gen, answer)
}

// update applies edit to generation gen's state and schedule; false (and
// nothing changed) when another configuration has replaced it.
func (s *Service) update(gen uint64, edit func(*state, *schedule)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return false
	}
	edit(&s.st, &s.sch)
	return true
}

// retryIn schedules a retry RetryInterval from now, or after wait when the
// watcher asked for longer (capped at watch.MaxNext); no beat is sent
// before that wait, the scheduled one included.
func (s *Service) retryIn(gen uint64, wait time.Duration) {
	s.update(gen, func(_ *state, sch *schedule) {
		now := s.o.Elapsed()
		sch.retry = now + RetryInterval
		if wait > 0 {
			sch.notBefore = now + min(wait, watch.MaxNext)
			sch.retry = max(sch.retry, sch.notBefore)
		}
	})
}

// accepted records an accepted beat of generation gen. The answered next
// counts from the cycle's scheduled beat: a retry's acceptance keeps the
// cadence, and a slow answer never stretches it.
func (s *Service) accepted(gen uint64, answer watch.BeatAnswer) {
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		return
	}
	first := !s.st.acceptedAny || s.st.answer.Monitoring != answer.Monitoring || s.st.lastErr != "" || s.st.pairAgain != ""
	s.st.acceptedAt, s.st.acceptedWall, s.st.acceptedAny = s.o.Elapsed(), s.o.Now(), true
	s.st.answer, s.st.lastErr, s.st.pairAgain, s.st.mismatch = answer, "", "", false
	s.sch.next = s.sch.cycle + scale(answer.Next, s.sch.factor)
	s.sch.retry, s.sch.notBefore = 0, 0
	var rerr error
	if s.persisted != nil && s.o.StateDir != "" {
		if rerr = removeState(s.o.StateDir); rerr == nil {
			s.persisted = nil
		}
	}
	s.mu.Unlock()
	if rerr != nil {
		s.o.Log.Warn("watcher: the pair-again record could not be removed", "purpose", outbound.Watcher, "error", rerr)
	}
	if first {
		s.o.Log.Info("watcher: beat accepted", "purpose", outbound.Watcher, "monitoring", string(answer.Monitoring), "reason", answer.Reason, "warning", answer.Warning)
	}
}

// beatFailed records a refused or failed beat of generation gen: a
// definite answer waits for the scheduled beat (pair again keeps it),
// anything else is retried inside the cadence.
func (s *Service) beatFailed(gen uint64, cred Credential, err error) {
	f, _ := err.(*watch.Failure)
	switch {
	case watch.PairAgain(err):
		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			return
		}
		was := s.st.pairAgain
		s.st.pairAgain, s.st.lastErr = f.Code, err.Error()
		if was == "" {
			s.st.pairAgainSince = s.o.Now()
		}
		// Written until a write succeeds: a failed write is tried again at
		// the next refusal.
		var werr error
		r := stateRecord{Code: f.Code, Credential: cred.fingerprint(), Since: s.st.pairAgainSince.UTC().Format(time.RFC3339)}
		if s.o.StateDir != "" && (s.persisted == nil || s.persisted.Code != r.Code || s.persisted.Credential != r.Credential) {
			if werr = writeState(s.o.StateDir, r); werr == nil {
				s.persisted = &r
			}
		}
		s.mu.Unlock()
		if was != f.Code {
			s.o.Log.Warn("watcher: not watched: pair again with varlatch admin watcher pair", "purpose", outbound.Watcher, "code", string(f.Code))
		}
		if werr != nil {
			s.o.Log.Warn("watcher: the pair-again record could not be written", "purpose", outbound.Watcher, "error", werr)
		}
		return
	case watch.Is(err, watch.InstallationMismatch):
		s.fail(gen, func(st *state) { st.mismatch = true }, err)
		return
	}
	s.fail(gen, nil, err)
	var wait time.Duration
	if f != nil {
		wait = f.Wait
	}
	s.retryIn(gen, wait)
}

// fail records a failure of generation gen (edit, when set, changes the
// state with it) and logs it when it is not the last one again. err's
// text never holds the credential (watch.Failure's names no value).
func (s *Service) fail(gen uint64, edit func(*state), err error) {
	again := false
	if !s.update(gen, func(st *state, _ *schedule) {
		again = st.lastErr == err.Error()
		st.lastErr = err.Error()
		if edit != nil {
			edit(st)
		}
	}) {
		return
	}
	if !again {
		s.o.Log.Warn("watcher: "+err.Error(), "purpose", outbound.Watcher)
	}
}

// scale is d times f.
func scale(d time.Duration, f float64) time.Duration { return time.Duration(float64(d) * f) }

// Status is what the host shows of the watcher: the daemon's own facts
// apart from what the watcher said.
type Status struct {
	// Enabled is watcher = on; Endpoint its address.
	Enabled  bool   `json:"enabled"`
	Endpoint string `json:"endpoint,omitempty"`
	// The daemon's facts: readiness and hold as last seen, when a beat was
	// last sent and last accepted (RFC 3339, "" for never in this run).
	Ready        bool   `json:"ready"`
	Held         bool   `json:"held"`
	LastSent     string `json:"lastSent"`
	LastAccepted string `json:"lastAccepted"`
	// LastError is the last failure's text ("" after an accepted beat);
	// CredentialProblem what is wrong with the credential file.
	LastError         string `json:"lastError"`
	CredentialProblem string `json:"credentialProblem"`
	CredentialMode    string `json:"credentialMode"`
	// What the watcher said in its last accepted answer.
	Monitoring string `json:"monitoring"`
	Reason     string `json:"reason"`
	Warning    string `json:"warning"`
	// PairAgain is the code that ended the credential ("" for none).
	PairAgain string `json:"pairAgain"`
	// Coverage is unknown, watched, suspended or not watched; Watched is
	// Coverage == watched; Why says why it is not watched.
	Coverage Coverage `json:"coverage"`
	Watched  bool     `json:"watched"`
	Why      string   `json:"why"`
}

// OfflineStatus is what can be said with no varlatchd running, from the files
// alone (the database is never opened, no installation made): the settings
// and the credential file's checks, never its content; nothing is sent.
func OfflineStatus(w *config.Watcher, dataDir string) Status {
	if w == nil {
		return Status{Coverage: CoverageNotWatched, Why: "the watcher is off"}
	}
	st := Status{Enabled: true, Endpoint: w.Endpoint, Coverage: CoverageUnknown, Why: "varlatchd is not running: no beat is sent"}
	if _, why, err := ReadCredential(w.CredentialFile, w.Endpoint, -1, dataDir); err != nil {
		st.CredentialProblem = err.Error()
	} else {
		st.CredentialMode = why
	}
	if r := readStateOf(dataDir, backup.DirOwner(dataDir)); r != nil {
		// A pair again the running varlatchd recorded stands until a beat
		// is accepted or a pair succeeds (Decision 7).
		if c, _, err := ReadCredential(w.CredentialFile, w.Endpoint, -1, dataDir); err == nil && c.fingerprint() == r.Credential {
			st.PairAgain = string(r.Code)
			st.Coverage, st.Why = CoverageNotWatched, "pair again with varlatch admin watcher pair ("+string(r.Code)+")"
		}
	}
	return st
}

// Status is the service's state now.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Enabled: s.cfg != nil, Ready: s.st.ready, Held: s.st.held, LastError: s.st.lastErr,
		CredentialProblem: s.st.credentialProblem, CredentialMode: s.st.modeWhy, PairAgain: string(s.st.pairAgain)}
	if s.cfg != nil {
		st.Endpoint = s.cfg.Endpoint
	}
	if s.st.sentAny {
		st.LastSent = s.st.sentWall.UTC().Format(time.RFC3339)
	}
	if s.st.acceptedAny {
		st.LastAccepted = s.st.acceptedWall.UTC().Format(time.RFC3339)
		st.Monitoring, st.Reason, st.Warning = string(s.st.answer.Monitoring), s.st.answer.Reason, s.st.answer.Warning
	}
	st.Coverage, st.Why = s.coverage()
	st.Watched = st.Coverage == CoverageWatched
	return st
}

// coverage is the host's watching and why (Decision 7): not watched at once
// on a definite answer, and after Unwatched of elapsed time without an
// accepted beat; unknown before the first accepted answer; otherwise what the
// last accepted answer said. Called with mu held.
func (s *Service) coverage() (Coverage, string) {
	switch {
	case s.cfg == nil:
		return CoverageNotWatched, "the watcher is off"
	case s.st.pairAgain != "":
		return CoverageNotWatched, "pair again with varlatch admin watcher pair (" + string(s.st.pairAgain) + ")"
	case s.st.credentialProblem != "":
		return CoverageNotWatched, s.st.credentialProblem
	case s.st.mismatch:
		return CoverageNotWatched, "the Watcher Credential belongs to another installation: pair again"
	}
	last := s.st.since
	if s.st.acceptedAny {
		last = s.st.acceptedAt
	}
	if s.o.Elapsed()-last >= Unwatched {
		return CoverageNotWatched, "no beat has been accepted for 15 minutes"
	}
	if !s.st.acceptedAny {
		return CoverageUnknown, "no beat has been accepted yet"
	}
	switch s.st.answer.Monitoring {
	case watch.Stopped:
		return CoverageNotWatched, "the watcher service stopped watching this server (" + s.st.answer.Reason + ")"
	case watch.Suspended:
		return CoverageSuspended, "the watcher service suspended monitoring (" + s.st.answer.Reason + ")"
	case watch.Watching:
		return CoverageWatched, ""
	}
	return CoverageUnknown, "the watcher service's last answer is not known"
}
