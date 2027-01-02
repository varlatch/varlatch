// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

// ResponseCode is the service's closed response code set.
type ResponseCode string

const (
	CodeOK                     ResponseCode = "OK"
	CodeChainSuperseded        ResponseCode = "CHAIN_SUPERSEDED"
	CodeSequenceConflict       ResponseCode = "SEQUENCE_CONFLICT"
	CodeCredentialRevoked      ResponseCode = "CREDENTIAL_REVOKED"
	CodeInvalidCredential      ResponseCode = "INVALID_CREDENTIAL"
	CodeAuthenticationRequired ResponseCode = "AUTHENTICATION_REQUIRED"
	CodeSizeOutOfRange         ResponseCode = "SIZE_OUT_OF_RANGE"
	CodeNotEntitled            ResponseCode = "NOT_ENTITLED"
	CodeRateLimited            ResponseCode = "RATE_LIMITED"
	CodeMaintenance            ResponseCode = "MAINTENANCE"
	CodeArchiveUnknown         ResponseCode = "ARCHIVE_UNKNOWN"
	CodeValidationFailed       ResponseCode = "VALIDATION_FAILED"
	CodeInternal               ResponseCode = "INTERNAL"

	HTTPStatusOK, HTTPStatusValidationFailed, HTTPStatusCredentialRevoked = 200, 400, 401
	HTTPStatusNotEntitled, HTTPStatusArchiveUnknown                       = 403, 404
	HTTPStatusChainSuperseded, HTTPStatusSequenceConflict                 = 409, 409
	HTTPStatusSizeOutOfRange, HTTPStatusRateLimited                       = 413, 429
	HTTPStatusInternal, HTTPStatusMaintenance                             = 500, 503

	ReasonBaseTooLarge, ReasonBaseTooLargeText   = "base_too_large", "database too large for the replica limit"
	ReasonReplicaQuota, ReasonReplicaQuotaBase   = "replica_quota", "replica_quota_base"
	ReasonNotEntitled, ReasonDecommissioned      = "not_entitled", "decommissioned"
	ReasonReplicationDisabledCloud               = "replication_disabled_cloud"
	ReasonRateLimited, ReasonCloudBrake          = "rate_limited", "cloud_brake"
	ReasonCloudPressure, ReasonCloudMaintenance  = "cloud_pressure", "cloud_maintenance"
	ReasonCloudTransient, ReasonValidationFailed = "cloud_transient", "validation_failed"
)

var responseHTTPStatus = map[ResponseCode]int{
	CodeOK: 200, CodeValidationFailed: 400, CodeCredentialRevoked: 401, CodeInvalidCredential: 401,
	CodeAuthenticationRequired: 401, CodeNotEntitled: 403, CodeArchiveUnknown: 404,
	CodeChainSuperseded: 409, CodeSequenceConflict: 409, CodeSizeOutOfRange: 413,
	CodeRateLimited: 429, CodeInternal: 500, CodeMaintenance: 503,
}

// HTTPStatus returns the HTTP status for c, or 0 if unknown.
func (c ResponseCode) HTTPStatus() int { return responseHTTPStatus[c] }

type (
	IssuanceOutcome string
	RecordOutcome   string
)

const (
	OutcomePut             IssuanceOutcome = "put"
	OutcomeAlreadyRecorded IssuanceOutcome = "already_recorded"
	RecordRecorded         RecordOutcome   = "recorded"
	RecordAlreadyRecorded  RecordOutcome   = "already_recorded"
)

type EmbeddedRecordRef struct {
	ChainID   replica.ChainID
	Seq       uint64
	SHA256    replica.Digest
	VersionID string
}

type IssueRequest struct {
	ObjectMeta
	RequiredKeyVersions []int
	AuditPosition       replica.AuditPosition
	StateDigest         replica.Digest
	EmbeddedRecord      *EmbeddedRecordRef
}

type IssueResponse struct {
	Code                           ResponseCode
	Outcome                        IssuanceOutcome
	UploadToken, VersionID         string
	Reason, Field, Cutoff, Warning string
	RetryAfter                     time.Duration
}

type UploadResponse struct{ VersionID string }

type RecordRequest struct {
	ObjectMeta
	VersionID string
}

type RecordResponse struct {
	Code                           ResponseCode
	Outcome                        RecordOutcome
	Reason, Field, Cutoff, Warning string
	RetryAfter                     time.Duration
}

// Shipper is the transport seam (issue -> upload -> record).
type Shipper interface {
	Issue(ctx context.Context, req IssueRequest) (IssueResponse, error)
	Upload(ctx context.Context, uploadToken string, body io.ReadSeeker, size int64, md5Sum [16]byte) (UploadResponse, error)
	Record(ctx context.Context, req RecordRequest) (RecordResponse, error)
}

type ShipStats struct {
	Recorded, Skipped                  int
	LastCode                           ResponseCode
	LastReason, LastField, LastCutoff  string
	LastEntryChain, LastRecordedChain  replica.ChainID
	LastEntrySeq, LastRecordedSeq      uint64
	LastEntryPadded                    int64
	RetryAfter                         time.Duration
	PauseReason, PauseText, DropReason string
	LastWarning                        string
	Dropped, RebaseNow, LastRecordedOK bool
}

type drainOptions struct {
	allowPiggyback     bool
	paceInterval       time.Duration
	now                func() time.Time
	sleep              func(context.Context, time.Duration) error
	lastSend           *time.Time
	beforeBaseRecord   func(e SpoolEntry, verID string) error
	afterBaseConfirmed func(cid replica.ChainID) error
	onReuploadReset    func(cid replica.ChainID, seq uint64) bool
}

// DrainSpool ships queued spool entries in order through shipper, advancing
// st.ConfirmedPred on base (seq == 0) confirmation and enforcing spool bounds.
func DrainSpool(ctx context.Context, spool *Spool, shipper Shipper, st *ChainState) (ShipStats, error) {
	return drainSpool(ctx, spool, shipper, st, nil)
}

func orderSpoolEntries(entries []SpoolEntry, active replica.ChainID) []SpoolEntry {
	out := slices.Clone(entries)
	slices.SortStableFunc(out, func(a, b SpoolEntry) int {
		if (a.ChainID == active) != (b.ChainID == active) {
			if a.ChainID != active {
				return -1
			}
			return 1
		}
		return cmp.Or(bytes.Compare(a.ChainID[:], b.ChainID[:]), cmp.Compare(a.Seq, b.Seq))
	})
	return out
}

func canPiggyback(prev, next SpoolEntry) bool {
	return next.Seq > 0 && next.ChainID == prev.ChainID && next.Seq == prev.Seq+1 && !next.Uploaded
}

func drainSpool(ctx context.Context, spool *Spool, shipper Shipper, st *ChainState, opts *drainOptions) (ShipStats, error) {
	var stats ShipStats
	if spool == nil || shipper == nil || st == nil {
		return stats, errors.New("replication: DrainSpool requires spool, shipper, and state")
	}
	if st.SpoolDropped {
		return stats, nil
	}
	checkDrop := func(origErr error) (ShipStats, error) {
		if exceeded, reason := spool.CheckBounds(st.BasePaddedBytes, 0); exceeded {
			stats.Dropped, stats.DropReason = true, reason
			return stats, spool.DropAndBreak(st, reason)
		}
		return stats, origErr
	}
	confirmEntry := func(e SpoolEntry, warn string, skipped bool) error {
		if e.Seq == 0 {
			advanceConfirmedPred(st, e)
			if err := spool.store.SaveState(*st); err != nil {
				return err
			}
			if opts != nil && opts.afterBaseConfirmed != nil {
				if err := opts.afterBaseConfirmed(e.ChainID); err != nil {
					return err
				}
			}
		}
		if err := spool.MarkRecorded(e.ChainID, e.Seq); err != nil {
			return err
		}
		st.PendingSpool = spool.PendingSpoolRanges(st.ChainID, st)
		if err := spool.store.SaveState(*st); err != nil {
			return err
		}
		if skipped {
			stats.Skipped++
		}
		stats.Recorded++
		stats.LastRecordedOK, stats.LastRecordedChain, stats.LastRecordedSeq, stats.LastWarning = true, e.ChainID, e.Seq, warn
		return nil
	}
	handleResp := func(e SpoolEntry, code ResponseCode, reason, field, cutoff string, ra time.Duration) (bool, error) {
		stats.LastEntryChain, stats.LastEntrySeq, stats.LastEntryPadded = e.ChainID, e.Seq, e.PaddedBytes
		stats.LastReason, stats.LastField, stats.LastCutoff = reason, field, cutoff
		if ra > 0 {
			stats.RetryAfter = ra
		}
		return applyShipCode(spool, st, e, code, reason, field, opts, &stats)
	}
	pending := orderSpoolEntries(spool.Pending(), st.ChainID)
	var preIssued *IssueResponse
	for i, e := range pending {
		if !st.authorizesSpoolEntry(e.ChainID, e.Seq) {
			preIssued = nil
			continue
		}
		if droppedStats, err := checkDrop(nil); droppedStats.Dropped || err != nil {
			return droppedStats, err
		}
		if opts != nil && opts.paceInterval > 0 && opts.now != nil && opts.sleep != nil && opts.lastSend != nil {
			if !opts.lastSend.IsZero() {
				if wait := opts.paceInterval - opts.now().Sub(*opts.lastSend); wait > 0 {
					if err := opts.sleep(ctx, wait); err != nil {
						return stats, err
					}
				}
			}
			*opts.lastSend = opts.now()
		}
		var verID string
		if e.Uploaded && e.VersionID != "" && preIssued == nil {
			verID = e.VersionID
		} else {
			var iresp IssueResponse
			if preIssued != nil {
				iresp, preIssued = *preIssued, nil
			} else {
				var err error
				iresp, err = shipper.Issue(ctx, IssueRequest{ObjectMeta: e.ObjectMeta.clone(), RequiredKeyVersions: e.RequiredKeyVersions, AuditPosition: e.AuditPosition, StateDigest: e.StateDigest})
				if err != nil {
					return checkDrop(err)
				}
				if stop, rerr := handleResp(e, iresp.Code, iresp.Reason, iresp.Field, iresp.Cutoff, iresp.RetryAfter); stop || rerr != nil {
					return stats, rerr
				}
			}
			switch iresp.Outcome {
			case OutcomePut:
				var uerr error
				if verID, uerr = uploadIfNeeded(ctx, spool, shipper, e, iresp.UploadToken); uerr != nil {
					return checkDrop(uerr)
				}
				e.Uploaded, e.VersionID = true, verID
			case OutcomeAlreadyRecorded:
				if err := confirmEntry(e, iresp.Warning, true); err != nil {
					return stats, err
				}
				continue
			default:
				return stats, fmt.Errorf("replication: unknown issuance outcome %q", iresp.Outcome)
			}
		}
		if e.Seq == 0 && opts != nil && opts.beforeBaseRecord != nil {
			if err := opts.beforeBaseRecord(e, verID); err != nil {
				return stats, err
			}
		}
		if opts != nil && opts.allowPiggyback && i+1 < len(pending) && st.authorizesSpoolEntry(pending[i+1].ChainID, pending[i+1].Seq) && canPiggyback(e, pending[i+1]) {
			next := pending[i+1]
			iresp, err := shipper.Issue(ctx, IssueRequest{
				ObjectMeta: next.ObjectMeta.clone(), RequiredKeyVersions: next.RequiredKeyVersions, AuditPosition: next.AuditPosition, StateDigest: next.StateDigest,
				EmbeddedRecord: &EmbeddedRecordRef{ChainID: e.ChainID, Seq: e.Seq, SHA256: e.SHA256, VersionID: verID},
			})
			if err != nil {
				return checkDrop(err)
			}
			if iresp.Code != CodeOK {
				target := next
				if iresp.Code == CodeArchiveUnknown || iresp.Field == "embeddedRecord.versionId" {
					target = e
				}
				_, rerr := handleResp(target, iresp.Code, iresp.Reason, iresp.Field, iresp.Cutoff, iresp.RetryAfter)
				return stats, rerr
			}
			if err := confirmEntry(e, iresp.Warning, false); err != nil {
				return stats, err
			}
			cp := iresp
			preIssued = &cp
			continue
		}
		rresp, rerr := shipper.Record(ctx, RecordRequest{ObjectMeta: e.ObjectMeta.clone(), VersionID: verID})
		if rerr != nil {
			return checkDrop(rerr)
		}
		if stop, cerr := handleResp(e, rresp.Code, rresp.Reason, rresp.Field, rresp.Cutoff, rresp.RetryAfter); stop || cerr != nil {
			return stats, cerr
		}
		if err := confirmEntry(e, rresp.Warning, rresp.Outcome == RecordAlreadyRecorded); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func advanceConfirmedPred(st *ChainState, e SpoolEntry) {
	if e.Seq != 0 {
		return
	}
	if st.ConfirmedPred != nil && *st.ConfirmedPred == e.ChainID {
		if e.BaseGeneration > st.ConfirmedPredGen {
			st.ConfirmedPredGen = e.BaseGeneration
		}
		return
	}
	if st.ConfirmedPred == nil || e.BaseGeneration > st.ConfirmedPredGen {
		cp := e.ChainID
		st.ConfirmedPred = &cp
		st.ConfirmedPredGen = e.BaseGeneration
	}
}

func uploadIfNeeded(ctx context.Context, spool *Spool, shipper Shipper, e SpoolEntry, token string) (string, error) {
	if e.Uploaded && e.VersionID != "" {
		return e.VersionID, nil
	}
	obj, err := spool.openObject(ctx, e.ObjectMeta)
	if err != nil {
		return "", err
	}
	defer obj.Close()
	uresp, err := shipper.Upload(ctx, token, obj, e.PaddedBytes, e.MD5)
	if err != nil {
		return "", err
	}
	if err := obj.verifyRead(); err != nil {
		return "", err
	}
	if uresp.VersionID == "" {
		return "", errors.New("replication: upload returned empty versionId")
	}
	return uresp.VersionID, spool.MarkUploaded(e.ChainID, e.Seq, uresp.VersionID)
}

func applyShipCode(spool *Spool, st *ChainState, e SpoolEntry, code ResponseCode, reason, field string, opts *drainOptions, stats *ShipStats) (bool, error) {
	stats.LastCode = code
	drop := func(r string, rebase bool) (bool, error) {
		stats.Dropped, stats.RebaseNow, stats.DropReason = true, rebase, r
		return true, spool.DropAndBreak(st, r)
	}
	checkBounds := func() (bool, error) {
		if exceeded, r := spool.CheckBounds(st.BasePaddedBytes, 0); exceeded {
			return drop(r, false)
		}
		return true, nil
	}
	switch code {
	case CodeOK:
		return false, nil
	case CodeChainSuperseded, CodeSequenceConflict:
		return drop(fmt.Sprintf("cloud rejected chain: %s", code), true)
	case CodeSizeOutOfRange:
		if e.Seq > 0 {
			return drop("segment rejected with SIZE_OUT_OF_RANGE", true)
		}
		stats.PauseReason, stats.PauseText = ReasonBaseTooLarge, ReasonBaseTooLargeText
		if opts != nil {
			// Service commits its pause before retiring this queue.
			return true, nil
		}
		return checkBounds()
	case CodeArchiveUnknown, CodeValidationFailed:
		if code == CodeArchiveUnknown || field == "versionId" || field == "embeddedRecord.versionId" {
			_ = spool.ClearUploaded(e.ChainID, e.Seq)
			if opts != nil && opts.onReuploadReset != nil && opts.onReuploadReset(e.ChainID, e.Seq) {
				return drop(fmt.Sprintf("persistent %s after 3 re-upload attempts", code), true)
			}
		}
		return true, nil
	case CodeNotEntitled:
		if reason == replica.ReasonReplicaQuota {
			return checkBounds()
		}
		return true, nil
	case CodeRateLimited, CodeMaintenance, CodeInternal:
		return checkBounds()
	case CodeCredentialRevoked, CodeInvalidCredential, CodeAuthenticationRequired:
		return true, nil
	default:
		return true, fmt.Errorf("replication: unexpected cloud response code %q", code)
	}
}

type fakeChain struct {
	base       []byte
	segments   map[uint64][]byte
	wireHashes map[uint64]replica.Digest
	lastSeq    uint64
	replaces   *replica.ChainID
	superseded bool
}

// FakeShipper is an in-memory Shipper implementing ADR-0075 semantics with
// zero network I/O.
type FakeShipper struct {
	mu      sync.Mutex
	offline error
	chains  map[replica.ChainID]*fakeChain
	order   []replica.ChainID
	staged  map[string][]byte
	nextVer int
	OnIssue func(req IssueRequest) (IssueResponse, bool, error)
}

func NewFakeShipper() *FakeShipper {
	return &FakeShipper{chains: make(map[replica.ChainID]*fakeChain), staged: make(map[string][]byte)}
}

func (f *FakeShipper) SetOffline(err error) { f.mu.Lock(); f.offline = err; f.mu.Unlock() }

func (f *FakeShipper) checkSeqLocked(cid replica.ChainID, seq uint64, hash replica.Digest) (ResponseCode, bool) {
	ch, ok := f.chains[cid]
	switch {
	case !ok && seq != 0:
		return CodeSequenceConflict, false
	case !ok:
		return CodeOK, false
	case ch.wireHashes[seq] == hash && !hash.IsZero():
		return CodeOK, true
	case ch.superseded:
		return CodeChainSuperseded, false
	case ch.wireHashes[seq] != (replica.Digest{}):
		return CodeSequenceConflict, false
	case seq != ch.lastSeq+1:
		return CodeSequenceConflict, false
	default:
		return CodeOK, false
	}
}

func (f *FakeShipper) Issue(_ context.Context, req IssueRequest) (IssueResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.OnIssue != nil {
		if resp, handled, err := f.OnIssue(req); handled || err != nil {
			return resp, err
		}
	}
	if f.offline != nil {
		return IssueResponse{}, f.offline
	}
	if code, already := f.checkSeqLocked(req.ChainID, req.Seq, req.SHA256); code != CodeOK {
		return IssueResponse{Code: code}, nil
	} else if already {
		return IssueResponse{Code: CodeOK, Outcome: OutcomeAlreadyRecorded}, nil
	}
	return IssueResponse{Code: CodeOK, Outcome: OutcomePut, UploadToken: fmt.Sprintf("tok-%s-%d", req.ChainID, req.Seq)}, nil
}

func (f *FakeShipper) Upload(_ context.Context, _ string, body io.ReadSeeker, size int64, md5Sum [16]byte) (UploadResponse, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return UploadResponse{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.offline != nil {
		return UploadResponse{}, f.offline
	}
	if int64(len(raw)) != size || md5.Sum(raw) != md5Sum {
		return UploadResponse{}, errors.New("fake shipper: upload size or md5 mismatch")
	}
	f.nextVer++
	ver := fmt.Sprintf("v-%d", f.nextVer)
	f.staged[ver] = raw
	return UploadResponse{VersionID: ver}, nil
}

func (f *FakeShipper) Record(_ context.Context, req RecordRequest) (RecordResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.offline != nil {
		return RecordResponse{}, f.offline
	}
	if code, already := f.checkSeqLocked(req.ChainID, req.Seq, req.SHA256); code != CodeOK {
		return RecordResponse{Code: code}, nil
	} else if already {
		return RecordResponse{Code: CodeOK, Outcome: RecordAlreadyRecorded}, nil
	}
	raw, ok := f.staged[req.VersionID]
	if !ok {
		return RecordResponse{Code: CodeSequenceConflict}, nil
	}
	if int64(len(raw)) != req.PaddedBytes || sha256.Sum256(raw) != req.SHA256 {
		return RecordResponse{Code: CodeSizeOutOfRange}, nil
	}
	delete(f.staged, req.VersionID)
	if req.Seq == 0 {
		if req.ReplacesChainID != nil && f.chains[*req.ReplacesChainID] != nil {
			f.chains[*req.ReplacesChainID].superseded = true
		}
		f.chains[req.ChainID] = &fakeChain{
			base: raw, segments: map[uint64][]byte{},
			wireHashes: map[uint64]replica.Digest{0: req.SHA256}, replaces: cloneChainIDPtr(req.ReplacesChainID),
		}
		f.order = append(f.order, req.ChainID)
		return RecordResponse{Code: CodeOK, Outcome: RecordRecorded}, nil
	}
	ch := f.chains[req.ChainID]
	ch.segments[req.Seq], ch.wireHashes[req.Seq], ch.lastSeq = raw, req.SHA256, req.Seq
	return RecordResponse{Code: CodeOK, Outcome: RecordRecorded}, nil
}

func (f *FakeShipper) ObjectSource(cid replica.ChainID) (*replica.MemoryObjectSource, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch, ok := f.chains[cid]
	if !ok {
		return nil, false
	}
	segs := make(map[uint64][]byte, len(ch.segments))
	for k, v := range ch.segments {
		segs[k] = bytes.Clone(v)
	}
	return &replica.MemoryObjectSource{BaseBytes: bytes.Clone(ch.base), Segments: segs}, true
}
func (f *FakeShipper) ReplacesOf(cid replica.ChainID) *replica.ChainID {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ch, ok := f.chains[cid]; ok {
		return cloneChainIDPtr(ch.replaces)
	}
	return nil
}
func (f *FakeShipper) RecordedChains() []replica.ChainID {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]replica.ChainID(nil), f.order...)
}
