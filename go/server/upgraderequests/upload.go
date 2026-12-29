// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"os"
	"path/filepath"
	"slices"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
)

// UploadBinding is the passkey step-up approval binding for an offline
// `--from-dir` container release upload (ADR-0076 Decision 9, L5).
// Binding to sumsSha256 ensures the uploaded release matches the exact
// SHA256SUMS the operator approved on the first step-up call without uploading
// hundreds of megabytes twice.
func UploadBinding(installation, from, to, requestID, sumsSHA256 string) auth.Binding {
	short := sumsSHA256
	if len(short) > 12 {
		short = short[:12]
	}
	return auth.Binding{
		Operation: Operation,
		Target:    map[string]string{"installationId": installation},
		Body: jsvalue.Object{
			{Key: "from", Value: from},
			{Key: "kind", Value: "upload"},
			{Key: "requestId", Value: requestID},
			{Key: "sumsSha256", Value: sumsSHA256},
			{Key: "to", Value: to},
		},
		Query: map[string]string{},
		Summary: auth.ApprovalSummary{
			Title:   "Upload and upgrade Varlatch from " + from + " to " + to + " (SHA256SUMS " + short + "…): request " + requestID,
			Changes: []auth.ApprovalChange{{Field: "version", From: &from, To: &to}},
		},
	}
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// UploadContainer handles POST /v1/installation/upgrade-request/upload for
// offline container upgrades (`varlatch upgrade --remote --from-dir <dir>`):
//
//   - Call 1 (approvalID == ""): validates pre-flight & returns STEP_UP_REQUIRED
//     without reading any upload body.
//   - Call 2 (approvalID != ""): checks the passkey approval FIRST, streams the
//     multipart release files (+ optional tuf/ files) directly into a bounded
//     temporary directory under upgrade-staging/, validates SHA256SUMS digest,
//     file hashes, release.json, minimumLauncher, and boundedness/ACCEPT, then
//     atomically publishes upgrade-staging/<id>/, consumes the approval, audits
//     `installation.upgrade_uploaded` + `installation.upgrade_requested`, and
//     writes format-2 request.json for the launcher to verify offline.
func (s *Service) UploadContainer(
	ctx context.Context,
	req auth.Requester,
	version, requestID, sumsSHA256, approvalID string,
	mr *multipart.Reader,
) (State, error) {
	if !s.isManaged() {
		return State{}, domainerr.NotFound("Upgrade request")
	}
	if !release.ValidVersion(version) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "version must be a release version"}
	}
	if !upgraderequest.ValidRequestID(requestID) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "requestId must be a fresh upr_ id"}
	}
	if !isLowerHex64(sumsSHA256) {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "sumsSha256 must be a 64-character lowercase hex SHA-256 digest"}
	}

	installation, err := s.Installation(ctx)
	if err != nil {
		return State{}, err
	}

	s.mu.Lock()
	if s.fetching {
		s.mu.Unlock()
		return State{}, stateChanged("pending", "Another upgrade request is currently staging a release")
	}
	if err := s.planInTheWay(""); err != nil {
		s.mu.Unlock()
		return State{}, err
	}
	cur, _ := s.readContainer()
	if !cur.Final() {
		s.mu.Unlock()
		return State{}, stateChanged("pending", "Another upgrade request is pending or running: wait for it, or cancel it before the launcher stops Varlatch")
	}
	if cur.Request != nil && cur.Request.ID == requestID {
		s.mu.Unlock()
		return State{}, stateChanged("request-id-used", "This request id was used: start again for a new one")
	}
	ls := s.LauncherStatus()
	s.mu.Unlock()

	if ls == nil || ls.Record == nil || !ls.Record.Usable {
		return State{}, stateChanged("not-offered", "The container launcher is not ready in managed mode")
	}
	if err := s.checkContainerUploadOffered(ctx, ls, version); err != nil {
		return State{}, err
	}

	binding := UploadBinding(installation, s.Version, version, requestID, sumsSHA256)
	if approvalID == "" {
		return State{}, s.Approvals.StepUpRequired(ctx, req, binding)
	}
	// Verify approval BEFORE reading any multipart upload bytes.
	if err := s.Approvals.CheckApproval(ctx, req, approvalID, binding); err != nil {
		return State{}, err
	}
	if mr == nil {
		return State{}, &domainerr.Error{Code: "VALIDATION_FAILED", Message: "multipart/form-data upload body is required after passkey approval"}
	}

	s.mu.Lock()
	if s.fetching {
		s.mu.Unlock()
		return State{}, stateChanged("pending", "Another upgrade request is currently staging a release")
	}
	if err := s.planInTheWay(""); err != nil {
		s.mu.Unlock()
		return State{}, err
	}
	if cur2, _ := s.readContainer(); !cur2.Final() {
		s.mu.Unlock()
		return State{}, stateChanged("pending", "Another upgrade request is pending or running")
	}
	s.fetching = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.fetching = false
		s.mu.Unlock()
	}()

	sid, err := newStagingID()
	if err != nil {
		return State{}, err
	}
	allowUnsigned := ls.Unsigned && !ls.Signed
	allowIrreversible := ls.Accept != nil && ls.Accept.Valid && !ls.Accept.Used && ls.Accept.Version == version
	acceptUsedOpID := ""
	if ls.Accept != nil && ls.Accept.Used && ls.Accept.Version == version {
		acceptUsedOpID = ls.Accept.OperationID
		if acceptUsedOpID == "" {
			acceptUsedOpID = "an earlier operation"
		}
	}
	currentFloor := ""
	if ls.Record != nil {
		currentFloor = ls.Record.Floor
	}

	staged, ferr := streamAndStageUpload(ctx, uploadStageOpts{
		DataDir:           s.DataDir,
		StagingID:         sid,
		Version:           version,
		Arch:              s.arch(),
		SumsSHA256:        sumsSHA256,
		RunningVersion:    s.Version,
		RunningSchema:     s.SchemaVersion,
		RunningLauncher:   ls.LauncherVersion,
		CurrentFloor:      currentFloor,
		AllowUnsigned:     allowUnsigned,
		AllowIrreversible: allowIrreversible,
		AcceptUsedOpID:    acceptUsedOpID,
		NextRelease:       s.nextRelease(ls, version),
	}, mr)
	if ferr != nil {
		_ = RemoveStagingDir(s.DataDir, sid)
		var fe *FetchError
		if errors.As(ferr, &fe) {
			if (fe.Reason == "irreversible" || fe.Reason == "accept-used") && s.Writer != nil {
				actor := req.IdentityID
				auditReason := "accept-required"
				if fe.Reason == "accept-used" {
					auditReason = "accept-used"
				}
				meta := jsvalue.Object{
					{Key: "requestId", Value: requestID},
					{Key: "from", Value: s.Version},
					{Key: "to", Value: version},
					{Key: "class", Value: "irreversible"},
					{Key: "reason", Value: auditReason},
					{Key: "source", Value: "upload"},
					{Key: "detail", Value: fe.Message},
				}
				if ls.Accept != nil && ls.Accept.Version != "" {
					meta = append(meta, jsvalue.Member{Key: "acceptVersion", Value: ls.Accept.Version})
				}
				_, _ = s.recordOnce(ctx, requestID, audit.Event{Type: RefusedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: meta})
			}
			return State{}, stateChanged(fe.Reason, fe.Message)
		}
		return State{}, ferr
	}

	reqClass := "bounded"
	if s.Version != "" && s.SchemaVersion > 0 && !staged.manifest.Declaration.SafeFor(s.Version, s.SchemaVersion) {
		reqClass = "irreversible"
	}
	if reqClass == "bounded" && staged.manifest.SecurityFloor != nil {
		if cmp, ok := release.CompareVersions(*staged.manifest.SecurityFloor, s.Version); ok && cmp > 0 {
			reqClass = "irreversible"
		}
	}
	if reqClass == "bounded" && currentFloor != "" {
		if cmp, ok := release.CompareVersions(s.Version, currentFloor); ok && cmp < 0 {
			reqClass = "irreversible"
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.planInTheWay(""); err != nil {
		_ = RemoveStagingDir(s.DataDir, sid)
		return State{}, err
	}
	cur, _ = s.readContainer()
	if !cur.Final() {
		_ = RemoveStagingDir(s.DataDir, sid)
		return State{}, stateChanged("pending", "Another upgrade request is pending or running")
	}
	s.clearFinishedContainerFiles()

	now := s.now()
	file := upgraderequest.NewContainerUpgradeRequest(requestID, version, sid, req.IdentityID, now)
	last := Last{
		ID:          requestID,
		From:        s.Version,
		Version:     version,
		Kind:        upgraderequest.KindUpgrade,
		Class:       reqClass,
		StagingID:   sid,
		RequestedBy: req.IdentityID,
		RequestedAt: file.RequestedAt,
		ExpiresAt:   file.ExpiresAt,
	}

	lastWritten, written := false, false
	err = s.Writer.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.requestId') = ?`, RequestedEvent, requestID).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return stateChanged("request-id-used", "This request id was used: start again for a new one")
		}
		approval, err := s.Approvals.ConsumeApproval(ctx, tx, req, approvalID, binding)
		if err != nil {
			return err
		}
		actor := req.IdentityID
		upMeta := jsvalue.Object{
			{Key: "from", Value: s.Version},
			{Key: "to", Value: version},
			{Key: "requestId", Value: requestID},
			{Key: "sumsSha256", Value: sumsSHA256},
			{Key: "totalBytes", Value: staged.totalBytes},
			{Key: "tufFiles", Value: staged.tufFiles},
			{Key: "approvalId", Value: approval.ID},
			{Key: "passkeyId", Value: approval.PasskeyID},
			{Key: "userVerified", Value: approval.UserVerified},
		}
		if _, err := audit.Record(ctx, tx, audit.Event{Type: UploadedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: upMeta}); err != nil {
			return err
		}
		reqMeta := jsvalue.Object{
			{Key: "from", Value: s.Version},
			{Key: "to", Value: version},
			{Key: "kind", Value: upgraderequest.KindUpgrade},
			{Key: "source", Value: "upload"},
			{Key: "requestId", Value: requestID},
			{Key: "expiresAt", Value: file.ExpiresAt},
			{Key: "approvalId", Value: approval.ID},
			{Key: "passkeyId", Value: approval.PasskeyID},
			{Key: "userVerified", Value: approval.UserVerified},
			{Key: "class", Value: reqClass},
		}
		if _, err := audit.Record(ctx, tx, audit.Event{Type: RequestedEvent, Decision: audit.Info, ActorIdentityID: &actor, Metadata: reqMeta}); err != nil {
			return err
		}
		if err := s.writeLast(last); err != nil {
			return err
		}
		lastWritten = true
		if err := upgraderequest.WriteContainerRequest(s.DataDir, file); err != nil {
			if errors.Is(err, upgraderequest.ErrPending) {
				return stateChanged("pending", "Another upgrade request is pending")
			}
			return err
		}
		written = true
		return nil
	})
	if err != nil {
		s.takeBackContainer(requestID, cur.Request, lastWritten, written)
		_ = RemoveStagingDir(s.DataDir, sid)
		return State{}, err
	}
	CleanupStaleStaging(s.DataDir, sid, now)
	_ = upgraderequest.RemovePlan(s.DataDir) // the plan before it, over
	return s.Read(ctx)
}

// checkContainerUploadOffered checks all container pre-flight lines that do not
// require GitHub access (skipping release-check and rollback-safe; the uploaded
// release.json is checked directly during upload staging, and the launcher
// re-verifies everything offline).
func (s *Service) checkContainerUploadOffered(ctx context.Context, ls *launcherchan.Status, version string) error {
	if cmp, ok := release.CompareVersions(version, s.Version); !ok || cmp <= 0 {
		return stateChanged("not-offered", fmt.Sprintf("Version %s is not newer than the running release %s", version, s.Version))
	}
	if ls.Record != nil && slices.Contains(ls.Record.Undone, version) {
		return stateChanged("undone", fmt.Sprintf("The launcher previously undid an upgrade to %s; clear it with `docker exec <container> launcher clear-undone %s` or upgrade to a newer release", version, version))
	}
	if ls.Record != nil && ls.Record.Floor != "" {
		if cmp, ok := release.CompareVersions(version, ls.Record.Floor); ok && cmp < 0 {
			return stateChanged("not-offered", fmt.Sprintf("Version %s is below the launcher security floor %s", version, ls.Record.Floor))
		}
	}
	var lines []upgradecheck.Line
	if s.ContainerPreflight != nil {
		lines = s.ContainerPreflight(ctx, version)
	} else {
		lines = s.Preflight(ctx).Lines
	}
	hasLauncher := false
	for _, l := range lines {
		if l.ID == upgradecheck.LineReleaseCheck || l.ID == upgradecheck.LineRollbackSafe {
			continue
		}
		if l.ID == upgradecheck.LineLauncher {
			hasLauncher = true
		}
		if l.Status != upgradecheck.Pass {
			return stateChanged("not-offered", fmt.Sprintf("An offline upgrade to %s is not offered now: %s (%s)", version, l.Title, l.Detail))
		}
	}
	if !hasLauncher {
		return stateChanged("not-offered", "The container launcher pre-flight is not ready")
	}
	return nil
}

type uploadStageOpts struct {
	DataDir           string
	StagingID         string
	Version           string
	Arch              string
	SumsSHA256        string
	RunningVersion    string
	RunningSchema     int64
	RunningLauncher   string
	CurrentFloor      string
	AllowUnsigned     bool
	AllowIrreversible bool
	AcceptUsedOpID    string
	NextRelease       string // as fetchOptions' (the refusal's words)
}

type uploadStageResult struct {
	manifest   release.Manifest
	totalBytes int64
	tufFiles   int
}

func streamAndStageUpload(ctx context.Context, o uploadStageOpts, mr *multipart.Reader) (uploadStageResult, error) {
	if o.Arch != "amd64" && o.Arch != "arm64" {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("unsupported Linux architecture %q", o.Arch)}
	}
	root, err := makeStagingRoot(o.DataDir)
	if err != nil {
		return uploadStageResult{}, fmt.Errorf("staging root: %w", err)
	}
	finalDir := filepath.Join(root, o.StagingID)
	if _, err := os.Lstat(finalDir); err == nil {
		return uploadStageResult{}, fmt.Errorf("staging directory %s already exists", o.StagingID)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return uploadStageResult{}, err
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return uploadStageResult{}, err
	}
	tmpDir := filepath.Join(root, ".tmp-"+o.StagingID+"-"+hex.EncodeToString(rnd[:]))
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		return uploadStageResult{}, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	success := false
	defer func() {
		if !success {
			cleanup()
		}
	}()

	seen := map[string]bool{}
	digests := map[string][32]byte{}
	var (
		sumsBytes     []byte
		manifestBytes []byte
		hasBundle     bool
		hasUnsigned   bool
		tufCount      int
		tufBytes      int64
		totalBytes    int64
		tufDirCreated bool
	)

	for {
		if err := ctx.Err(); err != nil {
			return uploadStageResult{}, err
		}
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("reading upload multipart stream: %v", err), Err: err}
		}
		partName := part.FormName()
		isTUF, cleanName, maxBytes, ok := upgraderequest.ValidateUploadPartName(partName, o.Version, o.Arch)
		if !ok {
			_ = part.Close()
			return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("disallowed uploaded file %q", partName)}
		}
		key := cleanName
		if isTUF {
			key = upgraderequest.StagedTUFDir + "/" + cleanName
		}
		if seen[key] {
			_ = part.Close()
			return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("duplicate uploaded file %q", key)}
		}
		seen[key] = true

		dstDir := tmpDir
		if isTUF {
			tufCount++
			if tufCount > upgraderequest.MaxTUFFiles {
				_ = part.Close()
				return uploadStageResult{}, &FetchError{Reason: "oversize", Message: fmt.Sprintf("uploaded TUF metadata exceeds %d files", upgraderequest.MaxTUFFiles)}
			}
			dstDir = filepath.Join(tmpDir, upgraderequest.StagedTUFDir)
			if !tufDirCreated {
				if err := os.Mkdir(dstDir, 0o700); err != nil {
					_ = part.Close()
					return uploadStageResult{}, err
				}
				tufDirCreated = true
			}
		}

		dstPath := filepath.Join(dstDir, cleanName)
		f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			_ = part.Close()
			return uploadStageResult{}, err
		}
		h := sha256.New()
		var keepBuf []byte
		retain := !isTUF && (cleanName == "SHA256SUMS" || cleanName == release.ManifestAsset)

		w := io.MultiWriter(f, h)
		var bufWriter *limitedBuffer
		if retain {
			bufWriter = &limitedBuffer{limit: maxBytes}
			w = io.MultiWriter(f, h, bufWriter)
		}

		n, copyErr := io.Copy(w, io.LimitReader(part, maxBytes+1))
		_ = part.Close()
		if copyErr != nil {
			_ = f.Close()
			return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("reading uploaded %s: %v", key, copyErr), Err: copyErr}
		}
		if n > maxBytes {
			_ = f.Close()
			return uploadStageResult{}, &FetchError{Reason: "oversize", Message: fmt.Sprintf("uploaded %s exceeds %d bytes", key, maxBytes)}
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return uploadStageResult{}, err
		}
		if err := f.Close(); err != nil {
			return uploadStageResult{}, err
		}

		totalBytes += n
		if totalBytes > upgraderequest.MaxUploadTotalBytes {
			return uploadStageResult{}, &FetchError{Reason: "oversize", Message: fmt.Sprintf("uploaded release exceeds total limit of %d bytes", upgraderequest.MaxUploadTotalBytes)}
		}
		if isTUF {
			tufBytes += n
			if tufBytes > upgraderequest.MaxTUFTotalBytes {
				return uploadStageResult{}, &FetchError{Reason: "oversize", Message: fmt.Sprintf("uploaded TUF metadata exceeds %d bytes", upgraderequest.MaxTUFTotalBytes)}
			}
		} else {
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			digests[cleanName] = sum
			if retain && bufWriter != nil {
				keepBuf = bufWriter.buf
			}
			switch cleanName {
			case "SHA256SUMS":
				sumsBytes = keepBuf
			case release.ManifestAsset:
				manifestBytes = keepBuf
			case "SHA256SUMS.sigstore.json":
				hasBundle = true
			case "UNSIGNED":
				hasUnsigned = true
			}
		}
	}

	// Verify required release files are present and signature/UNSIGNED rules hold.
	if len(sumsBytes) == 0 {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: "upload is missing SHA256SUMS"}
	}
	gotSumsDigest := digests["SHA256SUMS"]
	if hex.EncodeToString(gotSumsDigest[:]) != o.SumsSHA256 {
		return uploadStageResult{}, &FetchError{
			Reason:  "hash-mismatch",
			Message: fmt.Sprintf("uploaded SHA256SUMS digest %x does not match approved sumsSha256 %s", gotSumsDigest, o.SumsSHA256),
		}
	}
	if hasUnsigned && hasBundle {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: "upload contains both UNSIGNED and SHA256SUMS.sigstore.json"}
	}
	if hasUnsigned && !o.AllowUnsigned {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: "unsigned uploads are refused on signed images"}
	}
	if !hasBundle && !hasUnsigned {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: "upload is missing SHA256SUMS.sigstore.json"}
	}

	sums, err := release.ParseSumsWithRole(release.RoleRelease, o.Version, sumsBytes)
	if err != nil {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("uploaded SHA256SUMS is invalid: %v", err), Err: err}
	}
	for _, spec := range upgraderequest.StagedReleaseFiles(o.Version, o.Arch) {
		if spec.Name == "SHA256SUMS" || spec.Name == "SHA256SUMS.sigstore.json" || spec.Name == "UNSIGNED" {
			continue
		}
		got, present := digests[spec.Name]
		if !present {
			return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("upload is missing required file %s", spec.Name)}
		}
		want, listed := sums[spec.Name]
		if !listed {
			return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("uploaded SHA256SUMS does not list %s", spec.Name)}
		}
		if got != want {
			return uploadStageResult{}, &FetchError{
				Reason:  "hash-mismatch",
				Message: fmt.Sprintf("uploaded %s does not match SHA256SUMS (got %x, expected %x)", spec.Name, got, want),
			}
		}
	}

	manifest, err := release.ParseManifest(manifestBytes)
	if err != nil {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("uploaded release.json is invalid: %v", err), Err: err}
	}
	if manifest.Version != o.Version {
		return uploadStageResult{}, &FetchError{Reason: "invalid-release", Message: fmt.Sprintf("uploaded release.json declares version %q, expected %q", manifest.Version, o.Version)}
	}
	if manifest.MinimumLauncher != nil && o.RunningLauncher != "" {
		if cmp, ok := release.CompareVersions(o.RunningLauncher, *manifest.MinimumLauncher); !ok || cmp < 0 {
			return uploadStageResult{}, &FetchError{
				Reason:  "minimum-launcher",
				Message: fmt.Sprintf("release %s requires launcher %s or newer (running %s); update the image using the verified digest in varlatchd-image.txt or the Release tab", o.Version, *manifest.MinimumLauncher, o.RunningLauncher),
			}
		}
	}
	if o.RunningVersion != "" && o.RunningSchema > 0 {
		irr := !manifest.Declaration.SafeFor(o.RunningVersion, o.RunningSchema)
		irrReason := fmt.Sprintf("upgrade %s -> %s is not rollback-safe for this installation", o.RunningVersion, o.Version)
		if !irr && manifest.SecurityFloor != nil {
			if cmp, ok := release.CompareVersions(*manifest.SecurityFloor, o.RunningVersion); ok && cmp > 0 {
				irr = true
				irrReason = fmt.Sprintf("upgrade %s -> %s raises the security floor to %s above %s", o.RunningVersion, o.Version, *manifest.SecurityFloor, o.RunningVersion)
			}
		}
		if !irr && o.CurrentFloor != "" {
			if cmp, ok := release.CompareVersions(o.CurrentFloor, o.RunningVersion); ok && cmp > 0 {
				irr = true
				irrReason = fmt.Sprintf("security floor %s is above %s", o.CurrentFloor, o.RunningVersion)
			}
		}
		if irr && !o.AllowIrreversible {
			if o.AcceptUsedOpID != "" {
				return uploadStageResult{}, &FetchError{
					Reason:  "accept-used",
					Message: fmt.Sprintf("VARLATCH_RELEASES_ACCEPT=%s was already used by operation %s and stays spent (removing the variable does not retry it). If that attempt ended before stopping, run `docker exec <container> launcher clear-accept %s` to re-arm it; otherwise wait for a newer release", o.Version, o.AcceptUsedOpID, o.Version),
				}
			}
			return uploadStageResult{}, &FetchError{
				Reason:  "irreversible",
				Message: irreversibleMessage(irrReason, o.Version, o.NextRelease),
			}
		}
	}

	if tufDirCreated {
		if df, err := os.Open(filepath.Join(tmpDir, upgraderequest.StagedTUFDir)); err == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	}
	if df, err := os.Open(tmpDir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return uploadStageResult{}, err
	}
	if rf, err := os.Open(root); err == nil {
		_ = rf.Sync()
		_ = rf.Close()
	}
	success = true
	return uploadStageResult{
		manifest:   manifest,
		totalBytes: totalBytes,
		tufFiles:   tufCount,
	}, nil
}

type limitedBuffer struct {
	buf   []byte
	limit int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if int64(len(b.buf))+int64(len(p)) > b.limit {
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}
