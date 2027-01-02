// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/outbound"
)

const (
	shipperStateName, shipperStateVersion, maxShipperStateSize = "shipper-state.json", 1, 16 << 10
	notEntitledWait, backoffMin, backoffMax                    = 24 * time.Hour, 5 * time.Second, 5 * time.Minute
	maxReuploadAttempts                                        = 3
)

// AmbiguousBaseMarker persists Decision 6 metadata only (no payload or secret).
type AmbiguousBaseMarker struct {
	ChainID        replica.ChainID `json:"chainId"`
	Seq            uint64          `json:"seq"`
	SHA256         replica.Digest  `json:"sha256"`
	PaddedBytes    int64           `json:"paddedBytes"`
	VersionID      string          `json:"versionId"`
	BaseGeneration uint64          `json:"baseGeneration"`
}

// ShipperState persists Decision 6 shipping/refusal metadata under <dataDir>/replica/shipper-state.json.
type ShipperState struct {
	FormatVersion      int                  `json:"formatVersion"`
	PairingBinding     string               `json:"pairingBinding,omitempty"`
	AmbiguousBase      *AmbiguousBaseMarker `json:"ambiguousBase,omitempty"`
	LastRecordedChain  string               `json:"lastRecordedChain,omitempty"`
	LastRecordedSeq    uint64               `json:"lastRecordedSeq,omitempty"`
	LastRecordedUnix   int64                `json:"lastRecordedUnix,omitempty"`
	ForkWarning        bool                 `json:"forkWarning,omitempty"`
	LastForkUnix       int64                `json:"lastForkUnix,omitempty"`
	BillingWarning     string               `json:"billingWarning,omitempty"`
	NotEntitledCutoff  string               `json:"notEntitledCutoff,omitempty"`
	NotEntitledReason  string               `json:"notEntitledReason,omitempty"`
	PauseReason        string               `json:"pauseReason,omitempty"`
	PauseText          string               `json:"pauseText,omitempty"`
	PairOrEnrolNeeded  string               `json:"pairOrEnrolNeeded,omitempty"`
	BaseTooLargePadded int64                `json:"baseTooLargePadded,omitempty"`
	BaseTooLargePages  uint32               `json:"baseTooLargePages,omitempty"`
}

func (s *LeafStore) SaveShipperState(st ShipperState) error {
	st.FormatVersion = shipperStateVersion
	raw, err := json.Marshal(st)
	if err != nil || len(raw)+1 > maxShipperStateSize {
		return cmp.Or(err, fmt.Errorf("replication: %s exceeds limit", shipperStateName))
	}
	repRoot, err := s.openReplicaRoot(true)
	if err != nil {
		return err
	}
	defer repRoot.Close()
	return atomicWriteInRoot(repRoot, shipperStateName, append(raw, '\n'))
}

func (s *LeafStore) LoadShipperState() (st ShipperState, err error) {
	repRoot, err := s.openReplicaRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return st, err
	}
	defer repRoot.Close()
	f, fi, err := openRegularInRoot(repRoot, shipperStateName, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	} else if err != nil {
		return st, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxShipperStateSize+1))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || fi.Size() > maxShipperStateSize || len(raw) > maxShipperStateSize || dec.Decode(&st) != nil || dec.Decode(&struct{}{}) != io.EOF || st.FormatVersion != shipperStateVersion {
		return ShipperState{}, fmt.Errorf("replication: corrupt %s", shipperStateName)
	}
	return st, nil
}

type HTTPShipperOptions struct {
	InstallationID, UserAgent string
	CredProvider              func() (ReplicaCredentialFile, bool)
	ControlClient             func(endpoint string) (replica.HTTPDoer, error)
	StorageClient             func(host string) (replica.HTTPDoer, error)
	Now                       func() time.Time
	PaceInterval              time.Duration
	Logger                    *slog.Logger
}

// ConfigureHostedShipping connects a daemon's service to its paired destination.
// Call before Run, once the local installation ID is available.
func (s *Service) ConfigureHostedShipping(installationID string, storageClient func(host, allow string) (replica.HTTPDoer, error)) {
	s.hostedStorageClient = storageClient
	paired := func() (backup.HostedDestination, ReplicaCredentialFile, bool) {
		cred, ok := s.ActiveCredential()
		if !ok {
			return backup.HostedDestination{}, ReplicaCredentialFile{}, false
		}
		dest, err := SelectHostedDestination(s.opts.DestinationsFile, s.destination)
		return dest, cred, err == nil && dest.InstallationID == installationID && cred.BoundToOriginRef(dest.Origin(), dest.InstallationRef)
	}
	s.shipper = NewHTTPShipper(HTTPShipperOptions{
		InstallationID: installationID,
		UserAgent:      s.opts.UserAgent,
		Now:            s.now,
		ControlClient:  s.opts.ControlClient,
		CredProvider: func() (ReplicaCredentialFile, bool) {
			_, cred, ok := paired()
			return cred, ok
		},
		StorageClient: func(host string) (replica.HTTPDoer, error) {
			dest, _, ok := paired()
			if !ok {
				return nil, ErrCredentialMissing
			}
			return storageClient(host, dest.StorageAllow)
		},
	})
}

type stagedUpload struct {
	url     string
	headers map[string]string
}

type HTTPShipper struct {
	opts    HTTPShipperOptions
	mu      sync.Mutex
	nextTok uint64
	uploads map[string]stagedUpload
}

func NewHTTPShipper(opts HTTPShipperOptions) *HTTPShipper {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.PaceInterval = cmp.Or(opts.PaceInterval, time.Second)
	return &HTTPShipper{opts: opts, uploads: make(map[string]stagedUpload)}
}

func (h *HTTPShipper) PaceInterval() time.Duration { return h.opts.PaceInterval }

func (h *HTTPShipper) clientAndCred(storageHost string) (*replica.Client, ReplicaCredentialFile, error) {
	if h.opts.CredProvider == nil {
		return nil, ReplicaCredentialFile{}, ErrCredentialMissing
	}
	cred, ok := h.opts.CredProvider()
	if !ok || cred.ReplicationCredential == "" {
		return nil, ReplicaCredentialFile{}, ErrCredentialMissing
	}
	var ctrl, stor replica.HTTPDoer
	var err error
	if h.opts.ControlClient != nil {
		ctrl, err = h.opts.ControlClient(cred.Endpoint)
	} else {
		ctrl = outbound.ReplicaControlClient(outbound.ReplicaOptions{Timeout: 30 * time.Second})
	}
	if err == nil && storageHost != "" {
		if h.opts.StorageClient != nil {
			stor, err = h.opts.StorageClient(storageHost)
		} else {
			stor, err = outbound.ReplicaStorageClient(outbound.ReplicaOptions{AllowedHost: storageHost})
		}
	}
	if err != nil {
		return nil, cred, errors.New("replication: transport initialization failed")
	}
	cli, err := replica.NewClient(replica.Client{Endpoint: cred.Endpoint, Control: ctrl, Storage: stor, UserAgent: h.opts.UserAgent, Now: h.opts.Now})
	return cli, cred, err
}

func classifyWireErr(err error) (ResponseCode, string, string, string, time.Duration, error) {
	if we := (*replica.WireError)(nil); errors.As(err, &we) {
		if we.Kind == replica.ErrKindWire && we.Code != "" {
			return ResponseCode(we.Code), we.Reason, we.Field, we.Cutoff, we.RetryAfter, nil
		}
		return "", "", "", "", 0, we
	}
	return "", "", "", "", 0, errors.New("replication: cloud request failed")
}

func (h *HTTPShipper) Issue(ctx context.Context, req IssueRequest) (IssueResponse, error) {
	if req.EmbeddedRecord != nil && (req.Seq == 0 || req.EmbeddedRecord.ChainID != req.ChainID) {
		return IssueResponse{}, errors.New("replication: embeddedRecord forbidden on base or cross-chain issue")
	}
	cli, cred, err := h.clientAndCred("")
	if err != nil {
		return IssueResponse{}, err
	}
	wreq := replica.IssueObjectRequest{
		InstallationID: h.opts.InstallationID, ChainID: req.ChainID, Seq: req.Seq, Kind: req.Kind,
		PaddedBytes: req.PaddedBytes, SHA256: req.SHA256, ContentMD5: base64.StdEncoding.EncodeToString(req.MD5[:]),
		ReplacesChainID: req.ReplacesChainID,
	}
	if emb := req.EmbeddedRecord; emb != nil {
		wreq.EmbeddedRecord = &replica.EmbeddedRecord{ChainID: emb.ChainID, Seq: emb.Seq, SHA256: emb.SHA256, VersionID: emb.VersionID}
	}
	resp, err := cli.IssueObject(ctx, cred.ReplicationCredential, wreq)
	if err != nil {
		code, reason, field, cutoff, ra, serr := classifyWireErr(err)
		return IssueResponse{Code: code, Reason: reason, Field: field, Cutoff: cutoff, RetryAfter: ra}, serr
	}
	out := IssueResponse{Code: CodeOK, Outcome: IssuanceOutcome(resp.Outcome), Warning: resp.Warning}
	if out.Outcome == OutcomePut {
		h.mu.Lock()
		h.nextTok++
		tok := fmt.Sprintf("u-%d", h.nextTok)
		h.uploads[tok] = stagedUpload{url: resp.UploadURL, headers: resp.UploadHeaders}
		h.mu.Unlock()
		out.UploadToken = tok
	}
	return out, nil
}

func (h *HTTPShipper) Upload(ctx context.Context, uploadToken string, body io.ReadSeeker, size int64, md5Sum [16]byte) (UploadResponse, error) {
	h.mu.Lock()
	st, ok := h.uploads[uploadToken]
	delete(h.uploads, uploadToken)
	h.mu.Unlock()
	u, err := url.Parse(st.url)
	if !ok || err != nil || u.Hostname() == "" {
		return UploadResponse{}, errors.New("replication: invalid storage upload target")
	}
	cli, _, err := h.clientAndCred(u.Hostname())
	if err != nil {
		return UploadResponse{}, err
	}
	ver, err := cli.UploadObject(ctx, st.url, st.headers, body, size, base64.StdEncoding.EncodeToString(md5Sum[:]))
	if err != nil {
		if we := (*replica.WireError)(nil); errors.As(err, &we) {
			return UploadResponse{}, we
		}
		return UploadResponse{}, errors.New("replication: storage upload failed")
	}
	return UploadResponse{VersionID: ver}, nil
}

func (h *HTTPShipper) Record(ctx context.Context, req RecordRequest) (RecordResponse, error) {
	cli, cred, err := h.clientAndCred("")
	if err != nil {
		return RecordResponse{}, err
	}
	resp, err := cli.RecordObject(ctx, cred.ReplicationCredential, replica.RecordObjectRequest{
		InstallationID: h.opts.InstallationID, ChainID: req.ChainID, Seq: req.Seq, SHA256: req.SHA256, VersionID: req.VersionID,
	})
	if err != nil {
		code, reason, field, cutoff, ra, serr := classifyWireErr(err)
		return RecordResponse{Code: code, Reason: reason, Field: field, Cutoff: cutoff, RetryAfter: ra}, serr
	}
	return RecordResponse{Code: CodeOK, Outcome: RecordOutcome(resp.Outcome), Warning: resp.Warning}, nil
}

type objKey struct {
	cid replica.ChainID
	seq uint64
}

func (s *Service) sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if s.opts.Sleep != nil {
		return s.opts.Sleep(ctx, d)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.after(d):
		return nil
	}
}

func (s *Service) canShipLocked(now time.Time) bool {
	if s.cred.pauseReason != "" || s.shipState.PairOrEnrolNeeded != "" || s.shipState.NotEntitledReason == "decommissioned" ||
		s.shipState.BaseTooLargePadded > 0 {
		return false
	}
	return s.backoffUntil.IsZero() || !now.Before(s.backoffUntil)
}

func (s *Service) expBackoffLocked(now time.Time) {
	s.backoffAttempts++
	delay := min(backoffMax, backoffMin<<min(s.backoffAttempts-1, 6))
	spread := delay * 15 / 100
	jitter := time.Duration(rand.Int64N(int64(2*spread)+1)) - spread
	s.backoffUntil = now.Add(min(backoffMax, delay+jitter))
}

func (s *Service) saveShipStateLocked() {
	if s.store != nil {
		_ = s.store.SaveShipperState(s.shipState)
	}
}

func (s *Service) commitShipStateLocked(next ShipperState) error {
	if err := s.store.SaveShipperState(next); err != nil {
		return err
	}
	s.shipState = next
	return nil
}

// A re-pair starts a new cloud baseline. Retire queued work for the previous
// binding before publishing the replacement so restart can repeat the reset.
func (s *Service) syncShippingBindingLocked() error {
	if s.shipper == nil || !s.cred.loaded || s.cred.revoked {
		return nil
	}
	c := s.cred.active
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", c.Endpoint, c.InstallationRef, c.BackupGeneration)))
	binding := fmt.Sprintf("%x", sum)
	switch s.shipState.PairingBinding {
	case binding:
		return nil
	case "":
		next := s.shipState
		next.PairingBinding = binding
		return s.commitShipStateLocked(next)
	default:
		s.needBase = true
		s.clearKeyLocked()
		if !s.st.ChainID.IsZero() {
			s.st.ConfirmedPred, s.st.ConfirmedPredGen = nil, 0
			if err := s.spool.DropAndBreak(&s.st, "hosted pairing changed"); err != nil {
				return err
			}
		}
		s.backoffAttempts, s.backoffUntil = 0, time.Time{}
		clear(s.reuploadAttempts)
		return s.commitShipStateLocked(ShipperState{PairingBinding: binding})
	}
}

func (s *Service) settleAmbiguousBaseLocked(ctx context.Context) (bool, error) {
	amb := s.shipState.AmbiguousBase
	if amb == nil || s.shipper == nil {
		return true, nil
	}
	if !s.canShipLocked(s.now()) {
		return false, nil
	}
	for _, e := range s.spool.Pending() {
		if e.ChainID == amb.ChainID && e.Seq == 0 {
			return true, nil
		}
	}
	resp, err := s.shipper.Record(ctx, RecordRequest{
		ObjectMeta: ObjectMeta{ChainID: amb.ChainID, Seq: 0, Kind: "base", PaddedBytes: amb.PaddedBytes, SHA256: amb.SHA256, BaseGeneration: amb.BaseGeneration},
		VersionID:  amb.VersionID,
	})
	if err != nil {
		s.applyShipResultLocked(ctx, ShipStats{}, err)
		return false, err
	}
	switch resp.Code {
	case CodeOK:
		advanceConfirmedPred(&s.st, SpoolEntry{ObjectMeta: ObjectMeta{ChainID: amb.ChainID, Seq: 0, BaseGeneration: amb.BaseGeneration}})
		if err := s.store.SaveState(s.st); err != nil {
			return false, err
		}
		next := s.shipState
		next.AmbiguousBase, next.BillingWarning, next.PauseReason, next.PauseText = nil, resp.Warning, "", ""
		next.LastRecordedChain, next.LastRecordedSeq, next.LastRecordedUnix = amb.ChainID.String(), 0, s.now().Unix()
		if err := s.commitShipStateLocked(next); err != nil {
			return false, err
		}
		s.backoffAttempts, s.backoffUntil = 0, time.Time{}
		return true, nil
	case CodeArchiveUnknown, CodeChainSuperseded, CodeSequenceConflict, CodeSizeOutOfRange:
		next := s.shipState
		next.AmbiguousBase = nil
		err := s.commitShipStateLocked(next)
		return err == nil, err
	default:
		s.applyShipResultLocked(ctx, ShipStats{LastCode: resp.Code, LastReason: resp.Reason, LastField: resp.Field, LastCutoff: resp.Cutoff, RetryAfter: resp.RetryAfter}, nil)
		return false, nil
	}
}

func (s *Service) drainLocked(ctx context.Context) error {
	if s.shipper == nil || len(s.spool.Pending()) == 0 || !s.canShipLocked(s.now()) {
		return nil
	}
	pace, allowPiggy := s.opts.PaceInterval, false
	if hs, ok := s.shipper.(*HTTPShipper); ok {
		pace, allowPiggy = hs.PaceInterval(), true
	}
	stats, err := drainSpool(ctx, s.spool, s.shipper, &s.st, &drainOptions{
		allowPiggyback: allowPiggy, paceInterval: pace, now: s.now, sleep: s.sleepCtx, lastSend: &s.lastSend,
		beforeBaseRecord: func(e SpoolEntry, verID string) error {
			next := s.shipState
			next.AmbiguousBase = &AmbiguousBaseMarker{ChainID: e.ChainID, Seq: 0, SHA256: e.SHA256, PaddedBytes: e.PaddedBytes, VersionID: verID, BaseGeneration: e.BaseGeneration}
			return s.commitShipStateLocked(next)
		},
		afterBaseConfirmed: func(cid replica.ChainID) error {
			if s.shipState.AmbiguousBase != nil && s.shipState.AmbiguousBase.ChainID == cid {
				next := s.shipState
				next.AmbiguousBase = nil
				return s.commitShipStateLocked(next)
			}
			return nil
		},
		onReuploadReset: func(cid replica.ChainID, seq uint64) bool {
			if s.reuploadAttempts == nil {
				s.reuploadAttempts = make(map[objKey]int)
			}
			s.reuploadAttempts[objKey{cid, seq}]++
			return s.reuploadAttempts[objKey{cid, seq}] >= maxReuploadAttempts
		},
	})
	s.applyShipResultLocked(ctx, stats, err)
	if stats.LastCode == CodeSizeOutOfRange && stats.LastEntrySeq == 0 {
		next := s.shipState
		next.BaseTooLargePadded, next.BaseTooLargePages = stats.LastEntryPadded, s.st.PageCount
		next.PauseReason, next.PauseText = ReasonBaseTooLarge, ReasonBaseTooLargeText
		if next.AmbiguousBase != nil && next.AmbiguousBase.ChainID == stats.LastEntryChain {
			next.AmbiguousBase = nil
		}
		if saveErr := s.commitShipStateLocked(next); saveErr != nil {
			return errors.Join(err, saveErr)
		}
		return errors.Join(err, s.retireOversizedBaseLocked())
	}
	return err
}

// Drop the definitively refused work while retaining the last cloud-confirmed
// predecessor. The persisted pause lets a restart finish an interrupted drop.
func (s *Service) retireOversizedBaseLocked() error {
	if len(s.spool.Pending()) == 0 {
		return nil
	}
	s.needBase = true
	s.clearKeyLocked()
	return s.spool.DropAndBreak(&s.st, ReasonBaseTooLarge)
}

func (s *Service) applyShipResultLocked(ctx context.Context, stats ShipStats, err error) {
	now := s.now()
	if stats.LastRecordedOK {
		s.shipState.LastRecordedChain, s.shipState.LastRecordedSeq, s.shipState.LastRecordedUnix, s.shipState.BillingWarning = stats.LastRecordedChain.String(), stats.LastRecordedSeq, now.Unix(), stats.LastWarning
		if stats.LastCode == "" || stats.LastCode == CodeOK {
			s.shipState.PauseReason, s.shipState.PauseText, s.shipState.NotEntitledCutoff, s.shipState.NotEntitledReason, s.shipState.BaseTooLargePadded = "", "", "", "", 0
			s.backoffAttempts, s.backoffUntil = 0, time.Time{}
		}
	}
	if stats.Dropped || stats.RebaseNow {
		s.needBase = true
		s.clearKeyLocked()
		if stats.RebaseNow {
			s.schedule.NextForcedAt, s.backoffAttempts, s.backoffUntil = time.Time{}, 0, time.Time{}
			s.signalWake()
		}
	}
	switch stats.LastCode {
	case "", CodeOK:
		if err != nil {
			s.shipState.PauseReason, s.shipState.PauseText = ReasonCloudTransient, "cloud temporarily unreachable; retrying with backoff"
			s.expBackoffLocked(now)
		}
	case CodeChainSuperseded, CodeSequenceConflict:
		s.shipState.ForkWarning, s.shipState.LastForkUnix, s.shipState.PauseReason, s.shipState.PauseText = true, now.Unix(), "", ""
		if stats.LastCode == CodeChainSuperseded && s.shipState.AmbiguousBase != nil && s.shipState.AmbiguousBase.ChainID == stats.LastEntryChain {
			s.shipState.AmbiguousBase = nil
		}
	case CodeNotEntitled:
		switch stats.LastReason {
		case replica.ReasonReplicaQuota:
			s.shipState.PauseReason, s.shipState.PauseText = ReasonReplicaQuota, "replication storage quota full; waiting for older chains to expire; backups are unaffected"
			if stats.LastEntrySeq == 0 {
				s.shipState.PauseReason, s.shipState.PauseText = ReasonReplicaQuotaBase, "replication storage quota full: base cannot fit; backups are unaffected"
			}
			s.expBackoffLocked(now)
		case replica.ReasonReplicationDisabled:
			s.shipState.NotEntitledCutoff, s.shipState.NotEntitledReason, s.shipState.PauseReason, s.shipState.PauseText = stats.LastCutoff, "replication_disabled", ReasonReplicationDisabledCloud, "replication is switched off in the portal or not included in the plan"
			s.backoffUntil = now.Add(notEntitledWait)
		case replica.ReasonDecommissioned:
			s.shipState.NotEntitledCutoff, s.shipState.NotEntitledReason, s.shipState.PauseReason, s.shipState.PauseText = stats.LastCutoff, "decommissioned", ReasonDecommissioned, "server was decommissioned in the portal; pair again with sudo varlatch admin backup pair"
		default:
			s.shipState.NotEntitledCutoff, s.shipState.NotEntitledReason, s.shipState.PauseReason, s.shipState.PauseText = stats.LastCutoff, cmp.Or(stats.LastReason, "lapsed"), ReasonNotEntitled, "replication paused: plan lapsed"
			s.backoffUntil = now.Add(notEntitledWait)
		}
	case CodeRateLimited:
		s.shipState.PauseReason, s.shipState.PauseText = ReasonRateLimited, "replication rate-limited by cloud"
		if stats.RetryAfter > 0 {
			s.backoffUntil = now.Add(stats.RetryAfter)
		} else {
			s.expBackoffLocked(now)
		}
	case CodeMaintenance:
		switch stats.LastReason {
		case replica.ReasonBrake:
			s.shipState.PauseReason, s.shipState.PauseText = ReasonCloudBrake, "cloud replication is paused service-wide (brake); retrying with backoff"
			s.expBackoffLocked(now)
		case replica.ReasonPressure:
			s.shipState.PauseReason, s.shipState.PauseText = ReasonCloudPressure, "cloud storage is under pressure; retrying with backoff"
			s.expBackoffLocked(now)
		default:
			s.shipState.PauseReason, s.shipState.PauseText = ReasonCloudMaintenance, "cloud is under maintenance; retrying with backoff"
			if stats.LastReason == "" && stats.RetryAfter > 0 {
				s.backoffUntil = now.Add(min(max(stats.RetryAfter, time.Second), 300*time.Second))
			} else {
				s.expBackoffLocked(now)
			}
		}
	case CodeCredentialRevoked:
		if _, ok, _ := s.handleCredentialRevokedLocked(ctx); ok {
			s.shipState.PairOrEnrolNeeded, s.shipState.PauseReason, s.shipState.PauseText = "", "", ""
			s.backoffAttempts, s.backoffUntil = 0, time.Time{}
		} else {
			s.shipState.PairOrEnrolNeeded, s.shipState.PauseReason, s.shipState.PauseText = string(CodeCredentialRevoked), ReasonCredentialRevoked, "Replication Credential was revoked; run sudo varlatch admin replication enable"
		}
	case CodeInvalidCredential, CodeAuthenticationRequired:
		s.shipState.PairOrEnrolNeeded, s.shipState.PauseReason, s.shipState.PauseText = string(stats.LastCode), ReasonCredentialInvalid, "Replication Credential was rejected; run sudo varlatch admin replication enable"
	case CodeArchiveUnknown, CodeValidationFailed:
		if stats.LastCode == CodeValidationFailed && stats.LastField != "versionId" && stats.LastField != "embeddedRecord.versionId" {
			s.shipState.PauseReason, s.shipState.PauseText = ReasonValidationFailed, "cloud rejected replica request (VALIDATION_FAILED)"
			if s.opts.Logger != nil {
				s.opts.Logger.Error("replication request rejected by cloud", slog.String("code", string(CodeValidationFailed)), slog.String("field", stats.LastField))
			}
		}
		if !stats.RebaseNow {
			s.expBackoffLocked(now)
		}
	case CodeInternal:
		s.shipState.PauseReason, s.shipState.PauseText = ReasonCloudTransient, "cloud internal error; retrying with backoff"
		s.expBackoffLocked(now)
	}
	s.saveShipStateLocked()
}
