// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
)

const (
	DefaultEarlyBaseMinInterval = time.Hour
	DefaultDailyBaseInterval    = 24 * time.Hour
	DefaultForcedBackoffMin     = time.Minute
	DefaultForcedBackoffMax     = 30 * time.Minute

	ReasonRootKEKNotIdle     = "root_kek_not_idle"
	ReasonBaseRollbackFailed = "base rollback failed"
)

var (
	ErrNotIdle     = errors.New("replication: " + ReasonNotIdle)
	ErrChainBroken = errors.New("replication: chain is broken")
)

type BaseTrigger uint8

const (
	TriggerNone BaseTrigger = iota
	TriggerDaily
	TriggerEarlySize
	TriggerForced
)

// BaseSchedule tracks the daily scheduled base (at a random per-host phase),
// the 1-hour early-base cap (Decision 3), and bounded backoff on forced rebases.
type BaseSchedule struct {
	EarlyMinInterval time.Duration
	DailyInterval    time.Duration
	DailyPhase       time.Duration
	ForcedBackoffMin time.Duration
	ForcedBackoffMax time.Duration
	ProcessStartAt   time.Time
	BaseCreatedAt    time.Time
	NextDailyAt      time.Time
	ForcedAttempts   int
	NextForcedAt     time.Time
}

// dailyPhase picks a host's time of day for its daily base. A test replaces it.
var dailyPhase = func(time.Time) (time.Duration, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(DefaultDailyBaseInterval)), nil
}

func NewBaseSchedule(now time.Time) (*BaseSchedule, error) {
	phase, err := dailyPhase(now)
	if err != nil {
		return nil, err
	}
	s := &BaseSchedule{
		EarlyMinInterval: DefaultEarlyBaseMinInterval,
		DailyInterval:    DefaultDailyBaseInterval,
		DailyPhase:       phase,
		ForcedBackoffMin: DefaultForcedBackoffMin,
		ForcedBackoffMax: DefaultForcedBackoffMax,
		ProcessStartAt:   now,
	}
	s.NextDailyAt = nextDailySlot(now, s.DailyInterval, s.DailyPhase)
	return s, nil
}

func nextDailySlot(now time.Time, interval, phase time.Duration) time.Time {
	interval = cmp.Or(interval, DefaultDailyBaseInterval)
	phase = ((phase % interval) + interval) % interval
	slot := now.UTC().Truncate(interval).Add(phase)
	if !slot.After(now.UTC()) {
		slot = slot.Add(interval)
	}
	return slot
}

// earlyBaseElapsed returns elapsed time since the active base was created.
// In-process it uses monotonic time.Sub against BaseCreatedAt. After a restart
// (BaseCreatedAt zero), it uses the persisted wall-clock anchor only if present
// and not in the future relative to ProcessStartAt; otherwise it treats the
// base as created at process start so missing or stepped-back clocks never
// allow an immediate early base or hold it past the cap.
func (s *BaseSchedule) earlyBaseElapsed(now time.Time, st ChainState) time.Duration {
	if !s.BaseCreatedAt.IsZero() {
		return now.Sub(s.BaseCreatedAt)
	}
	start := s.ProcessStartAt
	if start.IsZero() {
		start = now
	}
	sinceStart := now.Sub(start)
	if st.BaseCreatedUnix <= 0 {
		return sinceStart
	}
	anchor := time.Unix(st.BaseCreatedUnix, 0)
	prior := start.Round(0).Sub(anchor)
	if prior < 0 {
		return sinceStart
	}
	return prior + sinceStart
}

func (s *BaseSchedule) Due(now time.Time, st ChainState, force bool) (BaseTrigger, bool) {
	if force || st.Broken || st.ChainID.IsZero() {
		if !s.NextForcedAt.IsZero() && now.Before(s.NextForcedAt) {
			return TriggerNone, false
		}
		return TriggerForced, true
	}
	if !s.NextDailyAt.IsZero() && !now.Before(s.NextDailyAt) {
		return TriggerDaily, true
	}
	earlyMin := cmp.Or(s.EarlyMinInterval, DefaultEarlyBaseMinInterval)
	if st.BasePaddedBytes > 0 && st.ChainSegPaddedBytes > st.BasePaddedBytes {
		if s.earlyBaseElapsed(now, st) >= earlyMin {
			return TriggerEarlySize, true
		}
	}
	return TriggerNone, false
}

func (s *BaseSchedule) RecordSuccess(now time.Time) {
	s.ForcedAttempts = 0
	s.NextForcedAt = time.Time{}
	s.BaseCreatedAt = now
	s.NextDailyAt = nextDailySlot(now, s.DailyInterval, s.DailyPhase)
}

func (s *BaseSchedule) RecordForcedFailure(now time.Time) time.Duration {
	minD := cmp.Or(s.ForcedBackoffMin, DefaultForcedBackoffMin)
	maxD := s.ForcedBackoffMax
	if maxD < minD {
		maxD = max(minD, DefaultForcedBackoffMax)
	}
	s.ForcedAttempts++
	delay := min(maxD, minD<<min(s.ForcedAttempts-1, 10))
	s.NextForcedAt = now.Add(delay)
	return delay
}

type BaseOptions struct {
	DB              *storage.DB
	Collector       *PageCollector
	Store           *LeafStore
	Spool           *Spool
	BEK             backup.BEK
	Release         replica.Release
	ConfigJSON      func() ([]byte, error)
	SnapshotOptions storage.SnapshotOptions
	MaxPages        int
	Now             func() time.Time
	// OnBaseMismatch is called on Decision 8 base-time tree mismatch with page
	// numbers only (never page contents).
	OnBaseMismatch func(failedChainID replica.ChainID, diffPages []uint32)
}

type BaseResult struct {
	State         ChainState
	Tree          *replica.Tree
	ChainKey      *replica.ChainKey
	Stats         replica.SealStats
	Entry         SpoolEntry
	FailedChainID *replica.ChainID
	MismatchPages []uint32
	Snapshot      storage.SnapshotBaseResult
}

type BaseBuilder struct {
	opts                    BaseOptions
	testHookAfterSnapshot   func() error
	testHookBeforeSaveState func() error
}

func NewBaseBuilder(opts BaseOptions) (*BaseBuilder, error) {
	if opts.DB == nil || opts.Collector == nil || opts.Store == nil || opts.Spool == nil || opts.ConfigJSON == nil {
		return nil, errors.New("replication: NewBaseBuilder requires DB, Collector, Store, Spool, and ConfigJSON")
	}
	opts.MaxPages = cmp.Or(opts.MaxPages, replica.MaxTreePages)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &BaseBuilder{opts: opts}, nil
}

// BuildBase captures a base snapshot with streaming WAL overlay and live page 1,
// checks Decision 8 base-time parity against prevTree when prevState is unbroken,
// seals a host-chosen ChainID base object into the spool, and commits leaves.bin,
// spool.json, and state.json (with ConfirmedPred and ReplacesChainID) before
// any Shipper call.
func (b *BaseBuilder) BuildBase(ctx context.Context, prevState *ChainState, prevTree *replica.Tree) (res BaseResult, retErr error) {
	cfgJSON, err := b.opts.ConfigJSON()
	if err != nil {
		return BaseResult{}, err
	}
	cfgSHA := sha256.Sum256(cfgJSON)

	repRoot, spoolRoot, workRoot, err := b.opts.Store.openValidatedRoots(true)
	if err != nil {
		return BaseResult{}, err
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()

	colBroken, _ := b.opts.Collector.Broken()
	canCompare := prevState != nil && !prevState.Broken && !prevState.ChainID.IsZero() &&
		prevTree != nil && !colBroken && b.opts.DB.CaptureEnabled()
	var compareGen uint64
	var rearmGen uint64
	if !canCompare {
		rearmGen = b.opts.DB.RearmCapture(b.opts.Collector.SetGeneration)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return BaseResult{}, err
	}
	snapName := fmt.Sprintf(".vltrep-partial-base-%x.db", rnd)
	snapPath := filepath.Join(b.opts.Store.WorkDir(), snapName)
	defer func() { _ = workRoot.Remove(snapName) }()

	var (
		tok             OverlayToken
		tip             TipMetadata
		overlayPages    map[uint32][]byte
		endTick         TickBatch
		tickDrained     bool
		notIdle         bool
		notIdleReason   string
		committed       bool
		baseFileWritten bool
		spoolAdded      bool
		newCID          replica.ChainID
	)
	defer func() {
		if committed {
			return
		}
		if spoolAdded {
			if derr := b.opts.Spool.Discard(newCID, 0); derr != nil {
				retErr = errors.Join(retErr, derr)
			}
		} else if baseFileWritten {
			if rerr := spoolRoot.Remove(SpoolObjectName(newCID, 0)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				retErr = errors.Join(retErr, rerr)
			} else if serr := syncRoot(spoolRoot); serr != nil {
				retErr = errors.Join(retErr, serr)
			}
		}
		if canCompare && tickDrained && !notIdle {
			restored := b.opts.DB.CaptureEnabled() &&
				b.opts.DB.CaptureGeneration() == compareGen &&
				b.opts.Collector.RestoreTick(compareGen, endTick)
			if !restored {
				b.opts.Collector.Break(ReasonBaseRollbackFailed)
				b.opts.DB.SetCaptureEnabled(false)
				_ = b.persistBrokenState(prevState, ReasonBaseRollbackFailed)
			}
		}
	}()

	onStart := func(_ *sql.Conn) error {
		if canCompare {
			compareGen = b.opts.Collector.Generation()
		}
		tok = b.opts.Collector.BeginOverlay()
		return nil
	}
	onEnd := func(c *sql.Conn) error {
		var rerr error
		tip, _, rerr = readTipMetadataInTx(ctx, c)
		if rerr != nil {
			return rerr
		}
		if !tip.Idle {
			notIdle = true
			notIdleReason = ReasonRootKEKNotIdle
			if tip.TooManyKeyVersions {
				notIdleReason = ReasonTooManyKeyVersions
				return fmt.Errorf("%w: %s", ErrNotIdle, ReasonTooManyKeyVersions)
			}
			return ErrNotIdle
		}
		var oerr error
		overlayPages, _, oerr = b.opts.Collector.EndOverlay(tok)
		if oerr != nil {
			return oerr
		}
		endTick = b.opts.Collector.DrainTick()
		tickDrained = true
		return nil
	}

	snapRes, err := b.opts.DB.SnapshotBase(ctx, snapPath, b.opts.SnapshotOptions, onStart, onEnd)
	if err != nil {
		if notIdle || errors.Is(err, ErrNotIdle) {
			reason := cmp.Or(notIdleReason, ReasonRootKEKNotIdle)
			b.opts.Collector.Break(reason)
			b.opts.DB.SetCaptureEnabled(false)
			if serr := b.persistBrokenState(prevState, reason); serr != nil {
				return BaseResult{}, errors.Join(err, serr)
			}
		}
		return BaseResult{}, err
	}
	if rearmGen != 0 && !b.opts.DB.MarkCaptureVerified(rearmGen) {
		return BaseResult{}, ErrStaleGeneration
	}
	if b.testHookAfterSnapshot != nil {
		if herr := b.testHookAfterSnapshot(); herr != nil {
			return BaseResult{}, herr
		}
	}
	pageSize := len(snapRes.Page1)
	if !replica.ValidPageSize(pageSize) || snapRes.PageCount <= 0 {
		return BaseResult{}, fmt.Errorf("replication: invalid base snapshot (pageSize=%d pageCount=%d)", pageSize, snapRes.PageCount)
	}
	if err := patchSnapshotRoot(workRoot, snapName, snapRes.Page1, overlayPages, pageSize, snapRes.PageCount); err != nil {
		return BaseResult{}, err
	}
	newTree, err := buildTreeFromWorkRoot(workRoot, snapName, pageSize, b.opts.MaxPages)
	if err != nil {
		return BaseResult{}, err
	}

	var failedChainID *replica.ChainID
	var mismatchPages []uint32
	if canCompare && !endTick.Broken {
		oldTree := prevTree.Clone()
		for pgno, data := range endTick.Pages {
			if err := oldTree.Set(pgno, replica.LeafHash(data)); err != nil {
				return BaseResult{}, err
			}
		}
		if endTick.Commits > 0 && endTick.DBSize > 0 {
			if err := oldTree.Truncate(int(endTick.DBSize)); err != nil {
				return BaseResult{}, err
			}
		}
		if oldTree.Root() != newTree.Root() {
			fid := prevState.ChainID
			failedChainID = &fid
			mismatchPages = oldTree.Diff(newTree, 64)
			if b.opts.OnBaseMismatch != nil {
				b.opts.OnBaseMismatch(fid, slices.Clone(mismatchPages))
			}
		}
	}

	cid, err := replica.NewChainID()
	if err != nil {
		return BaseResult{}, err
	}
	newCID = cid
	salt, err := NewChainSalt()
	if err != nil {
		return BaseResult{}, err
	}
	chainKey, err := replica.DeriveChainKey(b.opts.BEK, salt)
	if err != nil {
		return BaseResult{}, err
	}

	now := b.opts.Now().UTC()
	manifest := replica.BaseManifest{
		InstallationID: tip.InstallationID, ChainID: cid, HostTime: now.Format(time.RFC3339Nano),
		Release: b.opts.Release, PageSize: pageSize, PageCount: uint32(snapRes.PageCount),
		RequiredKeyVersions: slices.Clone(tip.RequiredKeyVersions), AuditPosition: tip.AuditPosition,
		StateDigest: newTree.Root(), FailedChainID: cloneChainIDPtr(failedChainID),
	}
	outPath := b.opts.Spool.ObjectPath(cid, 0)
	rawBytes := int64(snapRes.PageCount) * int64(pageSize)
	stats, err := replica.SealBase(outPath, snapPath, cfgJSON, manifest, chainKey, salt, replica.SealBaseOptions{Pace: baseSealPace(b.opts.DB, rawBytes)})
	if err != nil {
		var le *replica.LinkedError
		if !errors.As(err, &le) {
			chainKey.Clear()
			return BaseResult{}, err
		}
		baseFileWritten = true
		stats = le.Stats
		if serr := syncRoot(spoolRoot); serr != nil {
			chainKey.Clear()
			return BaseResult{}, err
		}
	} else {
		baseFileWritten = true
	}

	var pred *replica.ChainID
	var predGen uint64
	if prevState != nil {
		pred = cloneChainIDPtr(prevState.ConfirmedPred)
		predGen = prevState.ConfirmedPredGen
	}
	baseGen := NextBaseGeneration(prevState)
	entry := SpoolEntry{
		ObjectMeta: ObjectMeta{
			ChainID: cid, Seq: 0, Kind: "base", PaddedBytes: stats.PaddedBytes,
			SHA256: stats.SHA256, MD5: stats.MD5, ReplacesChainID: cloneChainIDPtr(pred),
			BaseGeneration: baseGen,
		},
		QueuedUnix: now.Unix(), RequiredKeyVersions: slices.Clone(tip.RequiredKeyVersions),
		AuditPosition: tip.AuditPosition, StateDigest: stats.StateDigest,
	}
	if err := b.opts.Store.WriteLeaves(cid, newTree); err != nil {
		chainKey.Clear()
		return BaseResult{}, err
	}
	if err := b.opts.Spool.Add(entry); err != nil {
		chainKey.Clear()
		return BaseResult{}, err
	}
	spoolAdded = true
	newState := ChainState{
		FormatVersion: stateFormatVersion, ChainID: cid, ChainSalt: salt, LastSeq: 0,
		LastWireSHA256: stats.SHA256, LastStateDigest: newTree.Root(), PageSize: pageSize,
		PageCount: uint32(snapRes.PageCount), BasePaddedBytes: stats.PaddedBytes, LastConfigSHA256: cfgSHA,
		Cursor: snapRes.Cursor, FailedChainID: cloneChainIDPtr(failedChainID),
		ConfirmedPred: cloneChainIDPtr(pred), ConfirmedPredGen: predGen,
		ReplacesChainID: cloneChainIDPtr(pred), BaseGeneration: baseGen,
		BaseCreatedUnix: now.Unix(), LastAuditPosition: tip.AuditPosition,
		PendingSpool: b.opts.Spool.PendingSpoolRanges(cid, prevState),
	}
	if b.testHookBeforeSaveState != nil {
		if herr := b.testHookBeforeSaveState(); herr != nil {
			chainKey.Clear()
			return BaseResult{}, herr
		}
	}
	crashPoint(b.opts.DB, CrashBaseBeforeState)
	if err := b.opts.Store.SaveState(newState); err != nil {
		chainKey.Clear()
		return BaseResult{}, err
	}
	committed = true
	return BaseResult{
		State: newState, Tree: newTree, ChainKey: chainKey, Stats: stats,
		Entry: entry, FailedChainID: failedChainID, MismatchPages: mismatchPages, Snapshot: snapRes,
	}, nil
}

func (b *BaseBuilder) persistBrokenState(prevState *ChainState, reason string) error {
	var broken ChainState
	have := false
	if prevState != nil && !prevState.ChainID.IsZero() {
		broken = *prevState
		have = true
	} else if diskSt, err := b.opts.Store.LoadState(); err == nil && !diskSt.ChainID.IsZero() {
		broken = diskSt
		have = true
	}
	if !have {
		return nil
	}
	broken.Broken = true
	broken.BrokenReason = reason
	return b.opts.Store.SaveState(broken)
}

func patchSnapshotRoot(workRoot *os.Root, name string, page1 []byte, overlay map[uint32][]byte, pageSize, pageCount int) error {
	f, _, err := openRegularInRoot(workRoot, name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(page1, 0); err != nil {
		_ = f.Close()
		return err
	}
	for pgno, data := range overlay {
		if pgno < 2 || int(pgno) > pageCount {
			continue
		}
		if len(data) != pageSize {
			_ = f.Close()
			return fmt.Errorf("replication: overlay page %d size %d != %d", pgno, len(data), pageSize)
		}
		if _, err := f.WriteAt(data, int64(pgno-1)*int64(pageSize)); err != nil {
			_ = f.Close()
			return err
		}
	}
	return errors.Join(f.Truncate(int64(pageCount)*int64(pageSize)), f.Sync(), f.Close())
}

func buildTreeFromWorkRoot(workRoot *os.Root, name string, pageSize, maxPages int) (*replica.Tree, error) {
	f, _, err := openRegularInRoot(workRoot, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return replica.BuildTreeFromReader(f, pageSize, maxPages)
}
