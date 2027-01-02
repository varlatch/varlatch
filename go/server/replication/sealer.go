// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
)

type TickOptions struct {
	Store      *LeafStore
	Spool      *Spool
	Collector  *PageCollector
	DB         *storage.DB
	ConfigJSON func() ([]byte, error)
	Now        func() time.Time
}

type TickResult struct {
	State      ChainState
	Stats      replica.SealStats
	Entry      SpoolEntry
	Dropped    bool
	DropReason string
}

type TickSealer struct {
	opts                    TickOptions
	testHookBeforeSaveState func() error
}

func NewTickSealer(opts TickOptions) (*TickSealer, error) {
	if opts.Store == nil || opts.Spool == nil {
		return nil, errors.New("replication: NewTickSealer requires Store and Spool")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &TickSealer{opts: opts}, nil
}

// SealTick validates the idle backstop and spool bounds, applies cut to tree,
// seals one VLTREP01 segment (including 0-commit heartbeat ticks), writes the
// object to spool via os.Root, appends leaves.journal, and commits state.json.
func (s *TickSealer) SealTick(st ChainState, tree *replica.Tree, chainKey *replica.ChainKey, cut TickCutover) (TickResult, error) {
	if !cut.Tip.Idle {
		reason := ReasonRootKEKNotIdle
		if cut.Tip.TooManyKeyVersions {
			reason = ReasonTooManyKeyVersions
		}
		if s.opts.Collector != nil {
			s.opts.Collector.Break(reason)
		}
		if s.opts.DB != nil {
			s.opts.DB.SetCaptureEnabled(false)
		}
		if !st.ChainID.IsZero() {
			st.Broken, st.BrokenReason = true, reason
			if serr := s.opts.Store.SaveState(st); serr != nil {
				return TickResult{State: st}, errors.Join(ErrNotIdle, serr)
			}
		}
		return TickResult{State: st}, ErrNotIdle
	}
	if st.Broken || st.ChainID.IsZero() || cut.Batch.Broken || tree == nil {
		return TickResult{State: st}, ErrChainBroken
	}
	if exceeded, reason := s.opts.Spool.CheckBounds(st.BasePaddedBytes, 0); exceeded {
		err := s.opts.Spool.DropAndBreak(&st, reason)
		return TickResult{State: st, Dropped: true, DropReason: reason}, err
	}

	pageCount := cut.Batch.DBSize
	if pageCount == 0 {
		pageCount = st.PageCount
	}
	if cut.Batch.Commits == 0 && len(cut.Batch.Pages) > 0 {
		return TickResult{State: st}, errors.New("replication: non-empty pages on zero-commit tick")
	}

	pgnos := make([]uint32, 0, len(cut.Batch.Pages))
	for pgno := range cut.Batch.Pages {
		if pgno >= 1 && pgno <= pageCount {
			pgnos = append(pgnos, pgno)
		}
	}
	slices.Sort(pgnos)

	prevPages := tree.Pages()
	var savedLeaves []LeafEntry
	rollback := func() {
		for _, sv := range savedLeaves {
			_ = tree.Set(sv.Pgno, sv.Hash)
		}
		_ = tree.Truncate(prevPages)
	}

	images := make([]replica.PageImage, 0, len(pgnos))
	entries := make([]LeafEntry, 0, len(pgnos))
	for _, pgno := range pgnos {
		data := cut.Batch.Pages[pgno]
		if old, ok := tree.Leaf(pgno); ok {
			savedLeaves = append(savedLeaves, LeafEntry{Pgno: pgno, Hash: old})
		}
		h := replica.LeafHash(data)
		if err := tree.Set(pgno, h); err != nil {
			rollback()
			return TickResult{State: st}, err
		}
		images = append(images, replica.PageImage{Pgno: pgno, Data: data})
		entries = append(entries, LeafEntry{Pgno: pgno, Hash: h})
	}
	if int(pageCount) < prevPages {
		for p := int(pageCount) + 1; p <= prevPages; p++ {
			if old, ok := tree.Leaf(uint32(p)); ok {
				savedLeaves = append(savedLeaves, LeafEntry{Pgno: uint32(p), Hash: old})
			}
		}
	}
	if err := tree.Truncate(int(pageCount)); err != nil {
		rollback()
		return TickResult{State: st}, err
	}

	var segCfg []byte
	nextCfgSHA := st.LastConfigSHA256
	if s.opts.ConfigJSON != nil {
		cfg, err := s.opts.ConfigJSON()
		if err != nil {
			rollback()
			return TickResult{State: st}, err
		}
		h := sha256.Sum256(cfg)
		if h != st.LastConfigSHA256 {
			segCfg, nextCfgSHA = cfg, h
		}
	}

	now := s.opts.Now().UTC()
	hostTime := now
	if cut.Batch.Commits > 0 && !cut.LastCommitAt.IsZero() {
		hostTime = cut.LastCommitAt.UTC()
	}
	nextSeq := st.LastSeq + 1
	nextDigest := tree.Root()
	manifest := replica.SegmentManifest{
		InstallationID: cut.Tip.InstallationID, ChainID: st.ChainID, Seq: nextSeq,
		PrevSHA256: st.LastWireSHA256, HostTime: hostTime.Format(time.RFC3339Nano),
		Commits: cut.Batch.Commits, PageCount: pageCount, ChangedPages: len(images),
		RequiredKeyVersions: slices.Clone(cut.Tip.RequiredKeyVersions),
		AuditPosition:       cut.Tip.AuditPosition, StateDigest: nextDigest,
	}
	wire, stats, err := replica.SealSegmentBytes(images, st.PageSize, segCfg, manifest, chainKey)
	if err != nil {
		rollback()
		return TickResult{State: st}, fmt.Errorf("replication: seal segment %d: %w", nextSeq, err)
	}
	if exceeded, reason := s.opts.Spool.CheckBounds(st.BasePaddedBytes, stats.PaddedBytes); exceeded {
		rollback()
		derr := s.opts.Spool.DropAndBreak(&st, reason)
		return TickResult{State: st, Dropped: true, DropReason: reason}, derr
	}
	if err := s.opts.Spool.WriteObject(st.ChainID, nextSeq, wire); err != nil {
		rollback()
		return TickResult{State: st}, err
	}
	crashPoint(s.opts.DB, CrashSealBeforeJournal)

	entry := SpoolEntry{
		ObjectMeta: ObjectMeta{
			ChainID: st.ChainID, Seq: nextSeq, Kind: "segment", PaddedBytes: stats.PaddedBytes,
			SHA256: stats.SHA256, MD5: stats.MD5,
		},
		QueuedUnix: now.Unix(), RequiredKeyVersions: slices.Clone(cut.Tip.RequiredKeyVersions),
		AuditPosition: cut.Tip.AuditPosition, StateDigest: nextDigest,
	}
	if err := s.opts.Store.AppendJournal(nextSeq, pageCount, nextDigest, entries); err != nil {
		rollback()
		return TickResult{State: st}, err
	}
	if err := s.opts.Spool.Add(entry); err != nil {
		rollback()
		return TickResult{State: st}, err
	}

	origState := st
	st.LastSeq = nextSeq
	st.LastWireSHA256 = stats.SHA256
	st.LastStateDigest = nextDigest
	st.PageCount = pageCount
	st.ChainSegPaddedBytes += stats.PaddedBytes
	st.LastConfigSHA256 = nextCfgSHA
	st.Cursor = cut.Cursor
	st.LastAuditPosition = cut.Tip.AuditPosition
	st.PendingSpool = s.opts.Spool.PendingSpoolRanges(st.ChainID, &origState)
	if s.testHookBeforeSaveState != nil {
		if herr := s.testHookBeforeSaveState(); herr != nil {
			rollback()
			if derr := s.opts.Spool.Discard(origState.ChainID, nextSeq); derr != nil {
				herr = errors.Join(herr, derr)
			}
			return TickResult{State: origState}, herr
		}
	}
	crashPoint(s.opts.DB, CrashSealBeforeState)
	if err := s.opts.Store.SaveState(st); err != nil {
		rollback()
		if derr := s.opts.Spool.Discard(origState.ChainID, nextSeq); derr != nil {
			err = errors.Join(err, derr)
		}
		return TickResult{State: origState}, err
	}
	return TickResult{State: st, Stats: stats, Entry: entry}, nil
}
