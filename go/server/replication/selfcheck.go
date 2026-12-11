// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

const (
	selfCheckFile     = "selfcheck.json"
	selfCheckInterval = 7 * 24 * time.Hour
	selfCheckMargin   = 64 << 20
	selfCheckFailed   = "self_check_failed"
)

var errSelfCheckUnavailable = errors.New("replication: self-check needs an active, fully recorded chain")

type SelfCheckStatus struct {
	LastAt     string `json:"lastAt,omitempty"`
	Status     string `json:"status"`
	ChainID    string `json:"chainId,omitempty"`
	CheckedSeq uint64 `json:"checkedSeq"`
	Reason     string `json:"reason,omitempty"`
}

type selfCheckSchedule struct {
	NextAt int64           `json:"nextAt"`
	Result SelfCheckStatus `json:"result"`
}

func (s *Service) loadSelfCheckLocked() error {
	if s.opts.SelfCheckFreeSpace == nil {
		return nil
	}
	root, err := s.store.openReplicaRoot(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	file, info, err := openRegularInRoot(root, selfCheckFile, os.O_RDONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	const maxSize = 4096
	raw, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return err
	}
	var next selfCheckSchedule
	if info.Size() > maxSize || len(raw) > maxSize || json.Unmarshal(raw, &next) != nil {
		return errors.New("replication: invalid self-check state")
	}
	switch next.Result.Status {
	case "", "ok", "failed", "skipped_low_space":
	default:
		return errors.New("replication: invalid self-check status")
	}
	s.selfCheck = next
	if next.NextAt > 0 {
		now := s.now()
		s.selfCheckDue = now.Add(min(time.Unix(next.NextAt, 0).Sub(now), selfCheckInterval+24*time.Hour))
	}
	return nil
}

func (s *Service) saveSelfCheckLocked(next selfCheckSchedule, due time.Time) error {
	next.NextAt = due.Unix()
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	root, err := s.store.openReplicaRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := atomicWriteInRoot(root, selfCheckFile, append(raw, '\n')); err != nil {
		return err
	}
	s.selfCheck, s.selfCheckDue = next, due
	return nil
}

func (s *Service) recoverFailedSelfCheckLocked() error {
	result := s.selfCheck.Result
	if result.Status != "failed" || s.st.ChainID.IsZero() || result.ChainID != s.st.ChainID.String() {
		return nil
	}
	s.needBase = true
	s.clearKeyLocked()
	if s.st.SpoolDropped && s.st.BrokenReason == selfCheckFailed {
		return nil
	}
	return s.spool.DropAndBreak(&s.st, selfCheckFailed)
}

type selfCheckJob struct {
	shipper *HTTPShipper
	tip     ChainState
	cred    ReplicaCredentialFile
}

// SelfCheck verifies the currently recorded replica without blocking uploads.
func (s *Service) SelfCheck(ctx context.Context) (SelfCheckStatus, error) {
	s.opMu.Lock()
	job, err := s.beginSelfCheckLocked(true)
	s.opMu.Unlock()
	if err != nil {
		return SelfCheckStatus{}, err
	}
	return s.runSelfCheck(ctx, job, true)
}

func (s *Service) beginSelfCheckLocked(manual bool) (*selfCheckJob, error) {
	shipper, ok := s.shipper.(*HTTPShipper)
	if !ok || s.selfCheckDone != nil || s.opts.SelfCheckFreeSpace == nil || !s.enabled || !s.captureWanted || s.st.Broken ||
		s.kekPaused.Load() || s.kekBroke.Load() || s.walHookErr() != nil || !s.canShipLocked(s.now()) ||
		s.shipState.PauseReason != "" || s.st.ChainID.IsZero() ||
		s.shipState.LastRecordedChain != s.st.ChainID.String() || s.shipState.LastRecordedSeq != s.st.LastSeq || s.opts.BEK == nil {
		if manual {
			return nil, errSelfCheckUnavailable
		}
		return nil, nil
	}
	now := s.now()
	if !manual && s.selfCheckDue.IsZero() {
		jitter := time.Duration(s.st.ChainID[0]) * (24 * time.Hour / 256)
		return nil, s.saveSelfCheckLocked(s.selfCheck, now.Add(selfCheckInterval+jitter))
	}
	if !manual && now.Before(s.selfCheckDue) {
		return nil, nil
	}
	if shipper.opts.CredProvider == nil {
		return nil, ErrCredentialMissing
	}
	cred, ok := shipper.opts.CredProvider()
	if !ok {
		return nil, ErrCredentialMissing
	}
	opts := shipper.opts
	opts.CredProvider = func() (ReplicaCredentialFile, bool) { return cred, true }
	if makeStorage := s.hostedStorageClient; makeStorage != nil {
		dest, err := SelectHostedDestination(s.opts.DestinationsFile, s.destination)
		if err != nil || dest.InstallationID != opts.InstallationID || !cred.BoundToOriginRef(dest.Origin(), dest.InstallationRef) {
			return nil, ErrCredentialMissing
		}
		opts.StorageClient = func(host string) (replica.HTTPDoer, error) { return makeStorage(host, dest.StorageAllow) }
	}
	s.selfCheckDone = make(chan struct{})
	return &selfCheckJob{shipper: NewHTTPShipper(opts), tip: s.st, cred: cred}, nil
}

func (s *Service) runSelfCheck(ctx context.Context, job *selfCheckJob, manual bool) (SelfCheckStatus, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	status, err := s.inspectRemoteReplica(checkCtx, job.shipper, job.tip)

	s.opMu.Lock()
	defer func() {
		s.refreshSnapshotLocked()
		close(s.selfCheckDone)
		s.selfCheckDone = nil
		s.opMu.Unlock()
	}()
	if err != nil {
		if !manual && ctx.Err() == nil {
			s.selfCheckDue = s.now().Add(time.Hour)
		}
		return SelfCheckStatus{}, err
	}
	active, ok := s.ActiveCredential()
	if !s.enabled || !s.captureWanted || s.kekPaused.Load() || s.kekBroke.Load() || s.st.ChainID != job.tip.ChainID ||
		!ok || active.BoundTo(job.cred.Endpoint, job.cred.InstallationRef, job.cred.BackupGeneration) != nil {
		return SelfCheckStatus{}, errSelfCheckUnavailable
	}
	now := s.now()
	status.LastAt, status.ChainID, status.CheckedSeq = now.UTC().Format(time.RFC3339), job.tip.ChainID.String(), job.tip.LastSeq
	if err := s.saveSelfCheckLocked(selfCheckSchedule{Result: status}, now.Add(selfCheckInterval)); err != nil {
		return SelfCheckStatus{}, err
	}
	if status.Status == "failed" {
		if err := s.recoverFailedSelfCheckLocked(); err != nil {
			return status, err
		}
		s.signalWake()
	}
	return status, nil
}

func (s *Service) inspectRemoteReplica(ctx context.Context, shipper *HTTPShipper, tip ChainState) (SelfCheckStatus, error) {
	available, err := s.opts.SelfCheckFreeSpace(s.store.WorkDir())
	if err != nil {
		return SelfCheckStatus{}, err
	}
	// Compare before adding or doubling lengths, which also handles a damaged
	// local state claiming more bytes than an int64 can represent.
	budget := (max(0, available) - selfCheckMargin) / 2
	if tip.BasePaddedBytes <= 0 || tip.ChainSegPaddedBytes < 0 ||
		tip.BasePaddedBytes > budget || tip.ChainSegPaddedBytes > budget-tip.BasePaddedBytes {
		return SelfCheckStatus{Status: "skipped_low_space", Reason: "insufficient_free_space"}, nil
	}
	work, err := os.MkdirTemp(s.store.WorkDir(), "selfcheck-")
	if err != nil {
		return SelfCheckStatus{}, err
	}
	defer os.RemoveAll(work)
	bek, err := s.opts.BEK()
	if err != nil {
		return SelfCheckStatus{}, err
	}
	if err := shipper.VerifyRemoteReplica(ctx, tip, bek, work); err != nil {
		if selfCheckIntegrityFailure(err) {
			return SelfCheckStatus{Status: "failed", Reason: "remote_chain_unverified"}, nil
		}
		return SelfCheckStatus{}, err
	}
	return SelfCheckStatus{Status: "ok"}, nil
}

func selfCheckIntegrityFailure(err error) bool {
	if wire := (*replica.WireError)(nil); errors.As(err, &wire) {
		if wire.Kind == replica.ErrKindWire && wire.Code == replica.CodeArchiveUnknown {
			return true
		}
		return wire.Route == replica.RouteFetch && (wire.Status == http.StatusNotFound ||
			(wire.Kind == replica.ErrKindMalformed && wire.Reason == replica.ReasonDownloadDigestMismatch))
	}
	for _, invalid := range []error{
		errSelfCheckChainMissing, replica.ErrIntegrity, replica.ErrFormat, replica.ErrSize, replica.ErrManifest,
		replica.ErrCompression, replica.ErrPadding, replica.ErrChainMismatch, replica.ErrInstallationMismatch,
		replica.ErrSequenceOrder, replica.ErrPrevHashMismatch, replica.ErrPageCountMismatch, replica.ErrDigestMismatch,
		replica.ErrInvalidPageRecord, replica.ErrNotIdle, replica.ErrAuditPositionMismatch, replica.ErrKeyVersionsMismatch,
	} {
		if errors.Is(err, invalid) {
			return true
		}
	}
	return false
}

func sweepSelfCheckWork(work *os.Root) error {
	names, err := fs.ReadDir(work.FS(), ".")
	if err != nil {
		return err
	}
	for _, child := range names {
		name := child.Name()
		suffix, ok := strings.CutPrefix(name, "selfcheck-")
		if ok && child.IsDir() && len(suffix) > 0 && len(suffix) <= 10 && strings.Trim(suffix, "0123456789") == "" {
			if err := work.RemoveAll(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
