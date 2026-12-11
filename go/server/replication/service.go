// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
)

const (
	DefaultTickInterval             = time.Minute
	stopSealTimeout                 = 5 * time.Second
	ReasonReplicationDisabled       = "replication_disabled"
	ReasonCaptureDisabledByOperator = "capture_disabled_by_operator"
	ReasonWALHookUnavailable        = "wal_hook_unavailable"
	ReasonKEKRotationPaused         = "kek_rotation_in_progress"
	ReasonChainBroken               = "chain_broken"

	walHookDisabledText = "WAL hook registration failed; capture disabled (writes and backups unaffected): "
	kekPausedText       = "paused during Root KEK rotation"
)

// Status describes live or offline replication state for CLI status and doctor.
type Status struct {
	Enabled            bool                      `json:"enabled"`
	Capture            string                    `json:"capture"`  // "on" or "off"
	Shipping           string                    `json:"shipping"` // "active", "paused", "stopped"
	Reason             string                    `json:"reason,omitempty"`
	ReasonText         string                    `json:"reasonText,omitempty"`
	ChainID            string                    `json:"chainId,omitempty"`
	ChainAgeSec        int64                     `json:"chainAgeSec,omitempty"`
	LastSeq            uint64                    `json:"lastSeq,omitempty"`
	LastRecordedSeq    uint64                    `json:"lastRecordedSeq,omitempty"`
	LastRecordedAt     string                    `json:"lastRecordedAt,omitempty"`
	LagSec             int64                     `json:"lagSec,omitempty"`
	Broken             bool                      `json:"broken,omitempty"`
	SpoolObjects       int                       `json:"spoolObjects"`
	SpoolBytes         int64                     `json:"spoolBytes"`
	SpoolOldestAgeSec  int64                     `json:"spoolOldestAgeSec,omitempty"`
	ForkWarning        bool                      `json:"forkWarning,omitempty"`
	BillingWarning     string                    `json:"billingWarning,omitempty"`
	CutoffAt           string                    `json:"cutoffAt,omitempty"`
	CredentialAdvisory string                    `json:"credentialAdvisory,omitempty"`
	SelfCheck          *SelfCheckStatus          `json:"selfCheck,omitempty"`
	Degraded           []string                  `json:"degraded,omitempty"`
	CaptureDuration    storage.DurationHistogram `json:"captureDuration"`
	BatchDuration      storage.DurationHistogram `json:"batchDuration"`
}

// Lagging reports whether an enabled replica's last confirmed upload is more than ten minutes old.
func (s Status) Lagging() bool {
	return s.Enabled && s.LagSec > 600
}

type ServiceOptions struct {
	ConfigDir, DataDir, DestinationsFile, InstallationID, UserAgent string
	ServiceGID                                                      int
	ControlClient                                                   func(endpoint string) (replica.HTTPDoer, error)
	SelfCheckFreeSpace                                              func(path string) (int64, error)
	Logger                                                          *slog.Logger
	Config                                                          *Config // optional override; nil reads <ConfigDir>/replication.json
	DB                                                              *storage.DB
	Collector                                                       *PageCollector
	Store                                                           *LeafStore
	BEK                                                             func() (backup.BEK, error)
	ConfigJSON                                                      func() ([]byte, error)
	Release                                                         replica.Release
	Shipper                                                         Shipper // nil disables shipping
	SpoolOptions                                                    SpoolOptions
	SnapshotOptions                                                 storage.SnapshotOptions
	MaxPages                                                        int
	TickInterval                                                    time.Duration
	PaceInterval                                                    time.Duration
	Now                                                             func() time.Time
	After                                                           func(time.Duration) <-chan time.Time
	Sleep                                                           func(context.Context, time.Duration) error
	OnBaseMismatch                                                  func(failedChainID replica.ChainID, diffPages []uint32)
}

// Service coordinates replication capture, startup recovery, base building,
// tick sealing, spool management, Root KEK pause/resume, live capture toggle,
// and disk-pressure eviction.
type Service struct {
	opts                                 ServiceOptions
	db                                   *storage.DB
	collector                            *PageCollector
	store                                *LeafStore
	spool                                *Spool
	builder                              *BaseBuilder
	sealer                               *TickSealer
	schedule                             *BaseSchedule
	shipper                              Shipper
	hostedStorageClient                  func(host, allow string) (replica.HTTPDoer, error)
	now                                  func() time.Time
	after                                func(time.Duration) <-chan time.Time
	enabled                              bool
	enabledFlag                          atomic.Bool
	destination                          string
	serviceGID                           int
	cred                                 credState
	shipState                            ShipperState
	selfCheck                            selfCheckSchedule
	selfCheckDue                         time.Time
	selfCheckDone                        chan struct{}
	backoffAttempts                      int
	backoffUntil, lastSend               time.Time
	reuploadAttempts                     map[objKey]int
	kekPaused, kekBroke                  atomic.Bool
	wakeCh                               chan struct{}
	opMu                                 sync.Mutex
	captureWanted, operatorOff, needBase bool
	st                                   ChainState
	tree                                 *replica.Tree
	chainKey                             *replica.ChainKey
	snapMu                               sync.Mutex // never held across DB or disk I/O
	snap                                 Status
	snapBaseUnix                         int64
	snapLastRecUnix                      int64
	snapCred                             ReplicaCredentialFile
	snapCredOK                           bool
	snapSpool                            *Spool
	testHookBeforeKEKBreakSave           func() error
}

func NewService(opts ServiceOptions) (*Service, error) {
	now, after := opts.Now, opts.After
	if now == nil {
		now = time.Now
	}
	if after == nil {
		after = time.After
	}
	opts.TickInterval = cmp.Or(opts.TickInterval, DefaultTickInterval)
	var cfg Config
	if opts.Config != nil {
		cfg = *opts.Config
	} else if c, _, err := LoadConfig(opts.ConfigDir); err != nil {
		return nil, err
	} else {
		cfg = c
	}
	if opts.ServiceGID == 0 {
		opts.ServiceGID = os.Getgid()
	}
	s := &Service{
		opts: opts, db: opts.DB, collector: opts.Collector, store: opts.Store,
		shipper: opts.Shipper, now: now, after: after,
		enabled: cfg.Enabled, destination: cfg.Destination, serviceGID: opts.ServiceGID, wakeCh: make(chan struct{}, 1),
	}
	s.enabledFlag.Store(cfg.Enabled)
	if !cfg.Enabled {
		s.snap = Status{Capture: "off", Shipping: "stopped", Reason: ReasonReplicationDisabled, ReasonText: "replication is disabled"}
		return s, nil
	}
	if err := s.initPipelineLocked(cfg.Capture); err != nil {
		return nil, err
	}
	s.inspectCredentialLocked()
	s.refreshSnapshotLocked()
	return s, nil
}

func (s *Service) initPipelineLocked(capture bool) error {
	if s.db == nil || s.collector == nil {
		return errors.New("replication: NewService requires DB and Collector when enabled")
	}
	if s.store == nil {
		s.store = NewLeafStore(s.opts.DataDir)
	}
	shipState, err := s.store.LoadShipperState()
	if err != nil {
		return err
	}
	if err := s.loadSelfCheckLocked(); err != nil {
		return err
	}
	s.captureWanted, s.operatorOff, s.needBase = capture, !capture, true
	spOpts := s.opts.SpoolOptions
	if spOpts.Now == nil {
		spOpts.Now = s.now
	}
	cfgFn := s.opts.ConfigJSON
	if cfgFn == nil {
		cfgFn = func() ([]byte, error) { return []byte(`{}`), nil }
	}
	spool, err := NewSpool(s.store, spOpts)
	if err != nil {
		return err
	}
	if s.builder, err = NewBaseBuilder(BaseOptions{
		DB: s.db, Collector: s.collector, Store: s.store, Spool: spool,
		Release: s.opts.Release, ConfigJSON: cfgFn, SnapshotOptions: s.opts.SnapshotOptions,
		MaxPages: s.opts.MaxPages, Now: s.now, OnBaseMismatch: s.opts.OnBaseMismatch,
	}); err != nil {
		return err
	}
	if s.sealer, err = NewTickSealer(TickOptions{
		Store: s.store, Spool: spool, Collector: s.collector, DB: s.db, ConfigJSON: cfgFn, Now: s.now,
	}); err != nil {
		return err
	}
	if s.schedule, err = NewBaseSchedule(s.now()); err != nil {
		return err
	}
	s.spool = spool
	s.shipState = shipState
	if s.walHookErr() != nil || !s.captureWanted {
		s.captureWanted = false
		s.disableCaptureLocked()
	}
	return nil
}

func (s *Service) Enabled() bool { return s.enabledFlag.Load() }

func (s *Service) walHookErr() error {
	if s.db == nil {
		return nil
	}
	return s.db.WALHookError()
}

func (s *Service) signalWake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Service) clearKeyLocked() {
	if s.chainKey != nil {
		s.chainKey.Clear()
		s.chainKey = nil
	}
}

func (s *Service) disableCaptureLocked() {
	if s.db != nil {
		s.db.SetCaptureEnabled(false)
		s.db.ResetCaptureCursor()
	}
	if s.collector != nil {
		s.collector.Disable()
	}
	s.clearKeyLocked()
}

// StartupRecover reconciles persisted state and WAL frames before schemaAtStart.
func (s *Service) StartupRecover(ctx context.Context) (StartupResult, error) {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	if !s.enabled {
		return StartupResult{Action: ActionNeedBase, Reason: ReasonReplicationDisabled}, nil
	}
	if s.walHookErr() != nil {
		s.disableCaptureLocked()
		return StartupResult{Action: ActionNeedBase, Reason: ReasonWALHookUnavailable}, nil
	}
	if !s.captureWanted {
		s.disableCaptureLocked()
		return StartupResult{Action: ActionNeedBase, Reason: ReasonCaptureDisabledByOperator}, nil
	}
	res, err := StartupRecover(ctx, StartupOptions{Store: s.store, DB: s.db, Collector: s.collector, MaxPages: s.opts.MaxPages})
	if err != nil {
		s.needBase = true
		return res, err
	}
	if rerr := s.spool.Reload(); rerr != nil {
		s.needBase = true
		return res, rerr
	}
	s.st, s.needBase = res.State, true
	if res.Action == ActionContinue && s.opts.BEK != nil {
		if bek, berr := s.opts.BEK(); berr == nil {
			if ck, derr := replica.DeriveChainKey(bek, res.State.ChainSalt); derr == nil {
				s.clearKeyLocked()
				if res.CaughtUp.Commits == 0 || s.collector.RestoreTick(s.collector.Generation(), res.CaughtUp) {
					s.tree, s.chainKey, s.needBase = res.Tree, ck, false
				} else {
					ck.Clear()
				}
			}
		}
	}
	return res, nil
}

// BreakForKEKRotation is called from kek.Engine.OnBeforeLeaveIdle on the writer
// goroutine before committing idle -> rewrapping or aborting. Never blocks on opMu.
func (s *Service) BreakForKEKRotation() {
	if !s.Enabled() {
		return
	}
	s.kekPaused.Store(true)
	s.kekBroke.Store(true)
	if s.db != nil {
		s.db.SetCaptureEnabled(false)
		s.db.ResetCaptureCursor()
	}
	if s.collector != nil {
		s.collector.Disable()
	}
	s.snapMu.Lock()
	s.snap.Capture, s.snap.Shipping, s.snap.Reason, s.snap.ReasonText = "off", "paused", ReasonKEKRotationPaused, kekPausedText
	s.snapMu.Unlock()
	s.signalWake()
}

// OnKEKRotationIdle wakes the service to start a fresh base on the new Root KEK version.
func (s *Service) OnKEKRotationIdle(_ int64) {
	if s.Enabled() {
		s.kekPaused.Store(false)
		s.signalWake()
	}
}

// SetCapture toggles capture live without restarting varlatchd.
func (s *Service) SetCapture(_ context.Context, on bool) error {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	return s.setCaptureLocked(on)
}

func (s *Service) setCaptureLocked(on bool) error {
	if !s.enabled {
		return errors.New("replication: service is not enabled")
	}
	if on {
		if s.walHookErr() != nil {
			s.captureWanted = false
			s.disableCaptureLocked()
			return storage.ErrWALHookUnavailable
		}
		if s.db != nil {
			s.db.SetCaptureEnabled(true)
			if s.collector != nil {
				s.db.RearmCapture(s.collector.SetGeneration)
			}
		}
		s.captureWanted, s.operatorOff, s.needBase = true, false, true
		s.signalWake()
		return nil
	}
	s.captureWanted, s.operatorOff, s.needBase = false, true, true
	s.disableCaptureLocked()
	if !s.st.ChainID.IsZero() {
		s.st.Broken, s.st.BrokenReason = true, ReasonCaptureDisabledByOperator
		return s.store.SaveState(s.st)
	}
	return nil
}

// EvictSpool drops all spooled objects under ADR-0040 disk pressure, breaks
// the chain while preserving ConfirmedPred, and returns bytes freed.
func (s *Service) EvictSpool() (int64, error) {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	if !s.enabled || s.spool == nil {
		return 0, nil
	}
	s.disableCaptureLocked()
	freed, err := s.spool.EvictSpool(&s.st)
	s.needBase = true
	return freed, err
}

// Step runs one deterministic replication cycle (idle re-check, base or tick
// seal, and optional Shipper drain).
func (s *Service) Step(ctx context.Context) error {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	if !s.enabled {
		return nil
	}
	if s.kekBroke.Load() {
		s.needBase = true
		s.clearKeyLocked()
		if !s.st.ChainID.IsZero() && !s.st.Broken {
			broken := s.st
			broken.Broken, broken.BrokenReason = true, ReasonRootKEKNotIdle
			if s.testHookBeforeKEKBreakSave != nil {
				if herr := s.testHookBeforeKEKBreakSave(); herr != nil {
					return herr
				}
			}
			if serr := s.store.SaveState(broken); serr != nil {
				return serr
			}
			s.st = broken
		}
		s.kekBroke.Store(false)
	}
	if s.walHookErr() != nil || !s.captureWanted {
		s.disableCaptureLocked()
		return nil
	}
	if s.kekPaused.Load() {
		var tip TipMetadata
		err := s.db.OnWriterRead(func(c *sql.Conn) error {
			var rerr error
			tip, rerr = ReadTipMetadata(ctx, c)
			return rerr
		})
		if err != nil || !tip.Idle {
			return err
		}
		s.kekPaused.Store(false)
		s.needBase = true
	}

	if err := s.syncShippingBindingLocked(); err != nil {
		return err
	}
	if s.shipState.BaseTooLargePadded > 0 {
		if err := s.retireOversizedBaseLocked(); err != nil {
			return err
		}
		var pages uint32
		if err := s.db.Reader().QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
			return err
		}
		if pages >= cmp.Or(s.shipState.BaseTooLargePages, s.st.PageCount) {
			return nil
		}
	}
	if err := s.recoverFailedSelfCheckLocked(); err != nil {
		return err
	}
	if s.shipper != nil && s.shipState.AmbiguousBase != nil {
		settled, serr := s.settleAmbiguousBaseLocked(ctx)
		if !settled || serr != nil {
			return serr
		}
		if s.shipState.AmbiguousBase != nil {
			if derr := s.drainLocked(ctx); derr != nil || s.shipState.AmbiguousBase != nil {
				return derr
			}
		}
	}

	now := s.now()
	if trig, due := s.schedule.Due(now, s.st, s.needBase || s.chainKey == nil || s.tree == nil); due {
		if err := s.stepBaseLocked(ctx, now, trig); err != nil {
			return err
		}
	} else if err := s.stepTickLocked(ctx); err != nil {
		return err
	}
	if err := s.drainLocked(ctx); err != nil {
		return err
	}
	check, err := s.beginSelfCheckLocked(false)
	if check != nil {
		go func() { _, _ = s.runSelfCheck(ctx, check, false) }()
	}
	return err
}

func (s *Service) stepBaseLocked(ctx context.Context, now time.Time, trig BaseTrigger) error {
	if s.opts.BEK == nil {
		return errors.New("replication: BEK provider not configured")
	}
	bek, err := s.opts.BEK()
	if err != nil {
		if trig == TriggerForced {
			s.schedule.RecordForcedFailure(now)
		}
		return err
	}
	s.builder.opts.BEK = bek
	defer func() { s.builder.opts.BEK = backup.BEK{} }()
	var prevSt *ChainState
	var prevTree *replica.Tree
	if !s.st.ChainID.IsZero() {
		cp := s.st
		prevSt = &cp
	}
	if !s.needBase && !s.st.Broken && s.tree != nil {
		prevTree = s.tree
	}
	res, err := s.builder.BuildBase(ctx, prevSt, prevTree)
	if err != nil {
		if diskSt, lerr := s.store.LoadState(); lerr == nil && diskSt.Broken {
			s.st, s.needBase = diskSt, true
			s.clearKeyLocked()
		}
		if errors.Is(err, ErrNotIdle) {
			s.kekPaused.Store(true)
			s.needBase = true
			s.disableCaptureLocked()
			return nil
		}
		if trig == TriggerForced {
			s.schedule.RecordForcedFailure(now)
		}
		return err
	}
	s.clearKeyLocked()
	s.st, s.tree, s.chainKey, s.needBase = res.State, res.Tree, res.ChainKey, false
	if s.shipState.BaseTooLargePadded > 0 {
		next := s.shipState
		if res.State.BasePaddedBytes >= next.BaseTooLargePadded {
			next.BaseTooLargePages = res.State.PageCount
			if err := s.commitShipStateLocked(next); err != nil {
				return err
			}
			return s.retireOversizedBaseLocked()
		}
		next.BaseTooLargePadded, next.BaseTooLargePages = 0, 0
		next.PauseReason, next.PauseText = "", ""
		if err := s.commitShipStateLocked(next); err != nil {
			return err
		}
	}
	s.schedule.RecordSuccess(now)
	return nil
}

func (s *Service) stepTickLocked(ctx context.Context) error {
	cut, err := s.collector.CutoverTick(ctx, s.db)
	if err != nil {
		if errors.Is(err, storage.ErrCaptureDisabled) || errors.Is(err, ErrStaleGeneration) {
			s.needBase = true
			s.clearKeyLocked()
			return nil
		}
		return err
	}
	if cut.Batch.Broken && cut.Tip.Idle {
		s.st.Broken, s.st.BrokenReason = true, cut.Batch.BrokenReason
		_ = s.store.SaveState(s.st)
		s.needBase = true
		s.clearKeyLocked()
		return nil
	}
	tr, serr := s.sealer.SealTick(s.st, s.tree, s.chainKey, cut)
	s.st = tr.State
	if serr != nil {
		s.needBase = true
		s.clearKeyLocked()
		if errors.Is(serr, ErrNotIdle) {
			s.kekPaused.Store(true)
			return nil
		}
		return serr
	}
	if tr.Dropped {
		s.needBase = true
		s.clearKeyLocked()
		return nil
	}
	crashPoint(s.db, CrashBetweenTicks)
	return nil
}

// SealForStop seals the commits no tick has taken yet into one last segment.
// It sends nothing: the segment waits in the spool. A clean stop's last close
// removes the WAL, so what it leaves unsealed no start can catch up, and the
// startup digest breaks the chain.
func (s *Service) SealForStop(ctx context.Context) error {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	if !s.enabled || !s.captureWanted || s.needBase || s.st.Broken || s.tree == nil || s.chainKey == nil ||
		s.kekPaused.Load() || s.kekBroke.Load() || s.walHookErr() != nil || !s.collector.Pending() {
		return nil
	}
	return s.stepTickLocked(ctx)
}

// Run drives Step on TickInterval and wakeup signals until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	defer func() {
		sealCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopSealTimeout)
		if err := s.SealForStop(sealCtx); err != nil && s.opts.Logger != nil {
			s.opts.Logger.Warn("replication: the last changes were not sealed; the next start may make a new base", "error", err)
		}
		cancel()
		s.opMu.Lock()
		done := s.selfCheckDone
		s.clearKeyLocked()
		s.opMu.Unlock()
		if done != nil {
			<-done
		}
	}()
	for !s.Enabled() {
		select {
		case <-ctx.Done():
			return
		case <-s.wakeCh:
		}
	}
	_ = s.Step(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wakeCh:
			if s.Enabled() {
				_ = s.Step(ctx)
			}
		case <-s.after(s.opts.TickInterval):
			if s.Enabled() {
				_ = s.Step(ctx)
			}
		}
	}
}

func (s *Service) refreshSnapshotLocked() {
	st := Status{Enabled: s.enabled, Capture: "off", Shipping: "stopped"}
	if result := s.selfCheck.Result; result.Status != "" {
		st.SelfCheck = &result
		if result.Status == "failed" {
			st.Degraded = append(st.Degraded, selfCheckFailed)
		}
	}
	if !s.st.ChainID.IsZero() {
		st.ChainID, st.LastSeq, st.Broken = s.st.ChainID.String(), s.st.LastSeq, s.st.Broken
		if s.st.FailedChainID != nil {
			st.Degraded = append(st.Degraded, "base_mismatch")
		}
	}
	if s.shipState.LastRecordedUnix > 0 {
		st.LastRecordedSeq = s.shipState.LastRecordedSeq
		st.LastRecordedAt = time.Unix(s.shipState.LastRecordedUnix, 0).UTC().Format(time.RFC3339)
	}
	st.ForkWarning, st.BillingWarning, st.CutoffAt = s.shipState.ForkWarning, s.shipState.BillingWarning, s.shipState.NotEntitledCutoff
	switch {
	case !s.enabled:
		st.Reason, st.ReasonText = ReasonReplicationDisabled, "replication is disabled"
	case s.walHookErr() != nil:
		st.Reason, st.ReasonText = ReasonWALHookUnavailable, walHookDisabledText+s.walHookErr().Error()
	case s.operatorOff || !s.captureWanted:
		st.Reason, st.ReasonText = ReasonCaptureDisabledByOperator, "capture turned off by operator; shipping stopped"
		st.Degraded = append(st.Degraded, "capture_off")
	case s.kekPaused.Load():
		st.Shipping, st.Reason, st.ReasonText = "paused", ReasonKEKRotationPaused, kekPausedText
	default:
		st.Capture, st.Shipping = "on", "paused"
		if r := cmp.Or(s.cred.pauseReason, s.shipState.PauseReason); r != "" {
			st.Reason, st.ReasonText = r, cmp.Or(s.cred.pauseText, s.shipState.PauseText)
		} else {
			if s.shipper != nil {
				st.Shipping = "active"
			}
			if st.Broken {
				st.Reason, st.ReasonText = ReasonChainBroken, s.st.BrokenReason
			}
		}
		if s.cred.advisory != "" {
			st.CredentialAdvisory = s.cred.advisory
		}
		if s.cred.pauseReason != "" || s.cred.advisory != "" || s.shipState.PairOrEnrolNeeded != "" {
			st.Degraded = append(st.Degraded, "credential")
		}
		if s.shipState.ForkWarning {
			st.Degraded = append(st.Degraded, "fork")
		}
		switch s.shipState.PauseReason {
		case ReasonReplicaQuota, ReasonReplicaQuotaBase:
			st.Degraded = append(st.Degraded, "quota")
		case ReasonNotEntitled, ReasonReplicationDisabledCloud, ReasonDecommissioned:
			st.Degraded = append(st.Degraded, "not_entitled")
		case ReasonBaseTooLarge:
			st.Degraded = append(st.Degraded, "base_too_large")
		}
	}
	s.snapMu.Lock()
	s.snap, s.snapSpool, s.snapLastRecUnix = st, s.spool, s.shipState.LastRecordedUnix
	s.snapBaseUnix = s.st.BaseCreatedUnix
	s.snapMu.Unlock()
}

// Status returns a lock-safe live snapshot including spool occupancy and
// storage capture/batch histograms.
func (s *Service) Status() Status {
	s.snapMu.Lock()
	st, sp, base, lastRec := s.snap, s.snapSpool, s.snapBaseUnix, s.snapLastRecUnix
	s.snapMu.Unlock()
	if st.SelfCheck != nil {
		result := *st.SelfCheck
		st.SelfCheck = &result
	}
	now := s.now()
	if st.ChainID != "" && base > 0 {
		st.ChainAgeSec = max(0, int64(now.Sub(time.Unix(base, 0)).Seconds()))
	}
	if lastRec > 0 {
		st.LagSec = max(0, int64(now.Sub(time.Unix(lastRec, 0)).Seconds()))
	}
	if st.Lagging() {
		st.Degraded = append(st.Degraded[:len(st.Degraded):len(st.Degraded)], "lag")
	}
	if s.Enabled() {
		if err := s.walHookErr(); err != nil {
			st.Capture, st.Shipping, st.Reason, st.ReasonText = "off", "stopped", ReasonWALHookUnavailable, walHookDisabledText+err.Error()
		} else if s.kekPaused.Load() && st.Reason != ReasonCaptureDisabledByOperator {
			st.Capture, st.Shipping, st.Reason, st.ReasonText = "off", "paused", ReasonKEKRotationPaused, kekPausedText
		}
	}
	if sp != nil {
		pending := sp.Pending()
		st.SpoolObjects = len(pending)
		var oldest int64
		for _, e := range pending {
			st.SpoolBytes += e.PaddedBytes
			if oldest == 0 || e.QueuedUnix < oldest {
				oldest = e.QueuedUnix
			}
		}
		if oldest > 0 {
			st.SpoolOldestAgeSec = max(0, int64(now.Sub(time.Unix(oldest, 0)).Seconds()))
		}
	}
	if s.db != nil {
		m := s.db.Metrics()
		st.CaptureDuration, st.BatchDuration = m.CaptureDuration, m.BatchDuration
	}
	return st
}
