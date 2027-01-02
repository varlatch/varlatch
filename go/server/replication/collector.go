// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

const (
	DefaultTickMapCapBytes     = 32 << 20
	DefaultBaseOverlayCapBytes = 64 << 20
	ReasonTickTooLarge         = "tick too large"
	ReasonOverlayTooLarge      = "base overlay too large"
	ReasonNotIdle              = "key rotation not idle"
	ReasonTooManyKeyVersions   = "too many organization key versions"
)

var (
	ErrTickTooLarge    = errors.New("replication: " + ReasonTickTooLarge)
	ErrOverlayTooLarge = errors.New("replication: " + ReasonOverlayTooLarge)
	ErrOverlayBroken   = errors.New("replication: base overlay invalidated")
	ErrStaleGeneration = errors.New("replication: stale capture generation")
)

type CollectorOptions struct {
	TickMapCapBytes     int
	BaseOverlayCapBytes int
	// OnBroken is called outside locks with the capture generation that broke
	// and its break reason; recipients must ignore stale generations.
	OnBroken func(gen uint64, reason string)
}

// OverlayToken identifies one opened base overlay bound to a capture generation.
type OverlayToken struct {
	gen uint64
	id  uint64
}

type TickBatch struct {
	Pages        map[uint32][]byte
	DBSize       uint32
	Commits      int
	Broken       bool
	BrokenReason string
}

type TickCutover struct {
	Batch           TickBatch
	Tip             TipMetadata
	Cursor          wal.Cursor
	Generation      uint64
	LastCommitAt    time.Time
	CutoverDuration time.Duration
}

type pageBuf struct {
	pages       map[uint32][]byte
	used, limit int
	dbSize      uint32
	minDBSize   uint32
	commits     int
}

func (b *pageBuf) reset(alloc bool) {
	b.pages, b.used, b.dbSize, b.minDBSize, b.commits = nil, 0, 0, 0, 0
	if alloc {
		b.pages = make(map[uint32][]byte)
	}
}

func (b *pageBuf) put(pr wal.PageRef) bool {
	if b.pages == nil {
		b.pages = make(map[uint32][]byte)
	}
	dst, ok := b.pages[pr.Pgno]
	delta := len(pr.Data)
	if ok {
		delta -= len(dst)
	}
	if b.used+delta > b.limit {
		return false
	}
	b.used += delta
	if cap(dst) < len(pr.Data) {
		dst = make([]byte, len(pr.Data))
	}
	dst = dst[:len(pr.Data)]
	copy(dst, pr.Data)
	b.pages[pr.Pgno] = dst
	return true
}

func (b *pageBuf) finish(dbSize uint32) {
	if dbSize < b.dbSize {
		for pgno, buf := range b.pages {
			if pgno > dbSize {
				b.used -= len(buf)
				delete(b.pages, pgno)
			}
		}
	}
	if dbSize > 0 && (b.minDBSize == 0 || dbSize < b.minDBSize) {
		b.minDBSize = dbSize
	}
	b.dbSize, b.commits = dbSize, b.commits+1
}

// PageCollector implements storage.GenPageConsumer and wal.PageConsumer with
// bounded tick and base-overlay page maps. Callbacks never wait on I/O.
type PageCollector struct {
	onBroken             func(gen uint64, reason string)
	mu                   sync.Mutex
	active, broken       bool
	gen                  uint64
	brokenReason         string
	tick, overlay        pageBuf
	lastDBSize           uint32
	lastCommitAt         time.Time
	overlayActive        bool
	overlayOverflow      bool
	overlaySeq           uint64
	overlayToken         OverlayToken
	staleDropped         int64
	tipMu                sync.Mutex
	tipConn              *sql.Conn
	tipStmt              *sql.Stmt
	nextOrgVerStmt       *sql.Stmt
	testHookAfterSwap    func()
	testHookBeforeNotify func()
}

func NewPageCollector(opts CollectorOptions) *PageCollector {
	p := &PageCollector{onBroken: opts.OnBroken, active: true}
	p.tick.limit, p.overlay.limit = opts.TickMapCapBytes, opts.BaseOverlayCapBytes
	if p.tick.limit <= 0 {
		p.tick.limit = DefaultTickMapCapBytes
	}
	if p.overlay.limit <= 0 {
		p.overlay.limit = DefaultBaseOverlayCapBytes
	}
	p.tick.reset(true)
	return p
}

func (p *PageCollector) invalidateOverlayLocked() {
	if p.overlayActive {
		p.overlayActive = false
		p.overlayOverflow = false
		p.overlayToken = OverlayToken{}
		p.overlay.reset(false)
	}
}

func (p *PageCollector) SetGeneration(gen uint64) {
	p.mu.Lock()
	p.gen, p.active, p.broken, p.brokenReason = gen, true, false, ""
	p.lastDBSize, p.lastCommitAt = 0, time.Time{}
	p.tick.reset(true)
	p.invalidateOverlayLocked()
	p.mu.Unlock()
}

// Disable stops collection, bumps generation so stale deliveries are dropped,
// and releases buffered page maps.
func (p *PageCollector) Disable() {
	p.mu.Lock()
	p.active = false
	p.gen++
	p.lastDBSize, p.lastCommitAt = 0, time.Time{}
	p.tick.reset(false)
	p.invalidateOverlayLocked()
	p.mu.Unlock()
}

func (p *PageCollector) Close() error {
	p.Disable()
	p.tipMu.Lock()
	defer p.tipMu.Unlock()
	var err1, err2 error
	if p.tipStmt != nil {
		err1 = p.tipStmt.Close()
	}
	if p.nextOrgVerStmt != nil {
		err2 = p.nextOrgVerStmt.Close()
	}
	p.tipStmt, p.nextOrgVerStmt, p.tipConn = nil, nil, nil
	return errors.Join(err1, err2)
}

func (p *PageCollector) Broken() (bool, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.broken, p.brokenReason
}

// Pending reports whether the open tick holds a commit.
func (p *PageCollector) Pending() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tick.commits > 0
}

func (p *PageCollector) Generation() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gen
}

// Break marks the collector broken with reason, clears buffered pages, and
// invokes OnBroken outside locks if this call transitioned broken from false.
func (p *PageCollector) Break(reason string) {
	p.mu.Lock()
	cb, ng, notifyReason := p.failLocked(reason)
	p.mu.Unlock()
	if cb != nil {
		cb(ng, notifyReason)
	}
}

// RestoreTick merges a previously drained open tick back into the collector
// under its lock when a base attempt fails after SnapshotBase's onEnd. Pages
// captured after the snapshot keep their newer image, and any later database
// shrink still wins. Returns false if the collector is broken, disabled, on a
// different generation, or merging would exceed TickMapCapBytes.
func (p *PageCollector) RestoreTick(gen uint64, prev TickBatch) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if prev.Broken || !p.active || p.broken || p.gen != gen {
		return false
	}
	if prev.Commits == 0 && len(prev.Pages) == 0 {
		return true
	}
	if p.tick.commits > 0 && p.tick.dbSize == 0 {
		return false
	}
	var maxPgno uint32
	if p.tick.commits > 0 {
		maxPgno = p.tick.dbSize
		if p.tick.minDBSize > 0 && (maxPgno == 0 || p.tick.minDBSize < maxPgno) {
			maxPgno = p.tick.minDBSize
		}
	} else {
		maxPgno = prev.DBSize
	}
	addBytes := 0
	for pgno, data := range prev.Pages {
		if pgno == 0 {
			return false
		}
		if maxPgno > 0 && pgno > maxPgno {
			continue
		}
		if _, newer := p.tick.pages[pgno]; newer {
			continue
		}
		addBytes += len(data)
	}
	if p.tick.used+addBytes > p.tick.limit {
		return false
	}
	for pgno, data := range prev.Pages {
		if maxPgno > 0 && pgno > maxPgno {
			continue
		}
		if _, newer := p.tick.pages[pgno]; newer {
			continue
		}
		if !p.tick.put(wal.PageRef{Pgno: pgno, Data: data}) {
			return false
		}
	}
	if p.tick.commits == 0 && prev.DBSize > 0 {
		p.tick.dbSize = prev.DBSize
		p.tick.minDBSize = prev.DBSize
		if p.lastDBSize == 0 {
			p.lastDBSize = prev.DBSize
		}
	}
	p.tick.commits += prev.Commits
	return true
}

func (p *PageCollector) StaleDropped() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.staleDropped
}

// BeginOverlay starts capturing committed pages into a base overlay and returns
// a token bound to the current capture generation.
func (p *PageCollector) BeginOverlay() OverlayToken {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.overlaySeq++
	tok := OverlayToken{gen: p.gen, id: p.overlaySeq}
	p.overlayOverflow = false
	if !p.active || p.broken {
		p.overlayActive, p.overlayToken = false, OverlayToken{}
		p.overlay.reset(false)
		return tok
	}
	p.overlayActive, p.overlayToken = true, tok
	p.overlay.reset(true)
	return tok
}

// EndOverlay finishes the overlay opened with tok. If that overlay was
// invalidated by a break, disable, generation change, or replacement open,
// EndOverlay returns ErrOverlayBroken without disturbing any newer overlay.
func (p *PageCollector) EndOverlay(tok OverlayToken) (map[uint32][]byte, uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.overlayActive || tok.id == 0 || tok != p.overlayToken || tok.gen != p.gen {
		return nil, 0, ErrOverlayBroken
	}
	overflow, pages, dbSize := p.overlayOverflow, p.overlay.pages, p.overlay.dbSize
	p.overlayActive, p.overlayOverflow, p.overlayToken = false, false, OverlayToken{}
	p.overlay.reset(false)
	if overflow {
		return nil, 0, ErrOverlayTooLarge
	}
	return pages, dbSize, nil
}

// OnCommitPagesGen copies committed WAL pages for capture generation gen into
// the bounded tick map and optional base overlay. Deliveries for any other
// generation or while disabled are dropped. Exceeding TickMapCapBytes breaks
// the chain immediately with ReasonTickTooLarge without waiting.
func (p *PageCollector) OnCommitPagesGen(gen uint64, pages []wal.PageRef, dbSize uint32) error {
	p.mu.Lock()
	if !p.active || gen != p.gen {
		p.staleDropped++
		p.mu.Unlock()
		return nil
	}
	if p.broken {
		p.mu.Unlock()
		return nil
	}
	for _, pr := range pages {
		if pr.Pgno == 0 {
			cb, ng, reason := p.failLocked("invalid page number 0")
			p.mu.Unlock()
			if cb != nil {
				cb(ng, reason)
			}
			return errors.New("replication: invalid page number 0")
		}
		if !p.tick.put(pr) {
			cb, ng, reason := p.failLocked(ReasonTickTooLarge)
			p.mu.Unlock()
			if cb != nil {
				cb(ng, reason)
			}
			return ErrTickTooLarge
		}
		if p.overlayActive && !p.overlayOverflow && !p.overlay.put(pr) {
			p.overlayOverflow = true
			p.overlay.reset(false)
		}
	}
	p.tick.finish(dbSize)
	if dbSize > 0 {
		p.lastDBSize = dbSize
	}
	p.lastCommitAt = time.Now()
	if p.overlayActive && !p.overlayOverflow {
		p.overlay.finish(dbSize)
	}
	p.mu.Unlock()
	return nil
}

// OnCommitPages satisfies wal.PageConsumer; SyncWALCapture uses OnCommitPagesGen.
func (p *PageCollector) OnCommitPages(pages []wal.PageRef, dbSize uint32) error {
	p.mu.Lock()
	gen := p.gen
	p.mu.Unlock()
	return p.OnCommitPagesGen(gen, pages, dbSize)
}

func (p *PageCollector) failLocked(reason string) (func(uint64, string), uint64, string) {
	first := !p.broken
	p.broken = true
	if p.brokenReason == "" {
		p.brokenReason = reason
	}
	p.tick.reset(false)
	p.invalidateOverlayLocked()
	if first {
		return p.onBroken, p.gen, p.brokenReason
	}
	return nil, 0, ""
}

// HandleResult processes one capture result for generation gen, dropping any
// result whose generation does not match the collector's active generation.
func (p *PageCollector) HandleResult(gen uint64, _ wal.Result, err error, anomaly storage.CaptureAnomaly) bool {
	p.mu.Lock()
	if !p.active || gen != p.gen {
		p.staleDropped++
		p.mu.Unlock()
		return false
	}
	if anomaly == storage.AnomalyNone && err == nil {
		p.mu.Unlock()
		return false
	}
	reason := p.brokenReason
	if reason == "" {
		reason = anomalyReason(anomaly, err)
	}
	cb, ng, notifyReason := p.failLocked(reason)
	p.mu.Unlock()
	if cb != nil {
		cb(ng, notifyReason)
	}
	return true
}

func anomalyReason(a storage.CaptureAnomaly, err error) string {
	switch {
	case a&storage.AnomalyStagingLimit != 0:
		return "transaction staging limit exceeded"
	case a&storage.AnomalyForeignWrite != 0:
		return "foreign write detected"
	case a&storage.AnomalyCycleGap != 0:
		return "WAL cycle gap detected"
	case a&storage.AnomalyTruncateRace != 0:
		return "checkpoint raced capture"
	case a&storage.AnomalyConsumerStop != 0:
		return ReasonTickTooLarge
	case err != nil:
		return fmt.Sprintf("capture error: %v", err)
	}
	return "capture anomaly"
}

func (p *PageCollector) drainLocked(fallbackDBSize uint32) TickBatch {
	dbSize := p.tick.dbSize
	if dbSize == 0 {
		dbSize = p.lastDBSize
	}
	if dbSize == 0 {
		dbSize = fallbackDBSize
	}
	if dbSize > 0 {
		p.lastDBSize = dbSize
	}
	out := TickBatch{Pages: p.tick.pages, DBSize: dbSize, Commits: p.tick.commits, Broken: p.broken, BrokenReason: p.brokenReason}
	p.tick.reset(p.active && !p.broken)
	return out
}

func (p *PageCollector) DrainTick() TickBatch {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.drainLocked(0)
}

// CutoverTick validates the capture baseline, captures any pending WAL frames,
// reads TipMetadata, and swaps the open tick map inside one write-locked
// snapshot on db's writer connection. A baseline mismatch, capture anomaly, or
// non-idle KEK state breaks the chain and discards the tick.
func (p *PageCollector) CutoverTick(ctx context.Context, db *storage.DB) (TickCutover, error) {
	var out TickCutover
	var notifyCB func(uint64, string)
	var notifyGen uint64
	var notifyReason string

	t0 := time.Now()
	err := db.CaptureAndRead(func(c *sql.Conn, gen uint64, cursor wal.Cursor) (bool, error) {
		p.tipMu.Lock()
		defer p.tipMu.Unlock()
		if p.tipConn != c || p.tipStmt == nil || p.nextOrgVerStmt == nil {
			if p.tipStmt != nil {
				_ = p.tipStmt.Close()
			}
			if p.nextOrgVerStmt != nil {
				_ = p.nextOrgVerStmt.Close()
			}
			stmt, perr := prepareTipStmt(ctx, c)
			if perr != nil {
				p.tipConn, p.tipStmt, p.nextOrgVerStmt = nil, nil, nil
				return false, perr
			}
			nextStmt, nerr := prepareNextOrgVerStmt(ctx, c)
			if nerr != nil {
				_ = stmt.Close()
				p.tipConn, p.tipStmt, p.nextOrgVerStmt = nil, nil, nil
				return false, nerr
			}
			p.tipConn, p.tipStmt, p.nextOrgVerStmt = c, stmt, nextStmt
		}
		tip, pageCount, rerr := queryTipMetadata(ctx, p.tipStmt, p.nextOrgVerStmt)
		if rerr != nil {
			return false, rerr
		}
		p.mu.Lock()
		if !p.active || gen != p.gen {
			p.staleDropped++
			p.mu.Unlock()
			return false, ErrStaleGeneration
		}
		if p.broken {
			out = TickCutover{
				Batch:        TickBatch{Broken: true, BrokenReason: p.brokenReason},
				Tip:          tip,
				Cursor:       cursor,
				Generation:   gen,
				LastCommitAt: p.lastCommitAt,
			}
			p.mu.Unlock()
			return true, nil
		}
		if !tip.Idle {
			reason := ReasonNotIdle
			if tip.TooManyKeyVersions {
				reason = ReasonTooManyKeyVersions
			}
			notifyCB, notifyGen, notifyReason = p.failLocked(reason)
			out = TickCutover{
				Batch:        TickBatch{Broken: true, BrokenReason: p.brokenReason},
				Tip:          tip,
				Cursor:       cursor,
				Generation:   gen,
				LastCommitAt: p.lastCommitAt,
			}
			p.mu.Unlock()
			return true, nil
		}
		out = TickCutover{
			Batch:        p.drainLocked(pageCount),
			Tip:          tip,
			Cursor:       cursor,
			Generation:   gen,
			LastCommitAt: p.lastCommitAt,
		}
		afterSwap := p.testHookAfterSwap
		p.mu.Unlock()
		if afterSwap != nil {
			afterSwap()
		}
		return false, nil
	})
	out.CutoverDuration = time.Since(t0)
	if notifyCB != nil {
		p.mu.Lock()
		beforeNotify := p.testHookBeforeNotify
		p.mu.Unlock()
		if beforeNotify != nil {
			beforeNotify()
		}
		notifyCB(notifyGen, notifyReason)
	}
	if err != nil {
		if broken, reason := p.Broken(); broken {
			out.Batch.Broken = true
			out.Batch.BrokenReason = reason
		}
	}
	return out, err
}
