// SPDX-License-Identifier: Apache-2.0

// Package fakecloud implements an in-process replica cloud handler
// and presigned storage endpoint for tests. It creates no HTTP
// clients or network dialers and depends only on go/lib/replica and stdlib.
package fakecloud

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

const (
	shortRetention = 48 * time.Hour
	fullRetention  = 14 * 24 * time.Hour
	restoreGrace   = time.Hour
	timeFormatMs   = "2006-01-02T15:04:05.000Z"
)

// Conditions configures operational refusals and warnings on the fake cloud.
type Conditions struct {
	QuotaFull         bool
	NotEntitled       bool
	NotEntitledReason string // "", "replication_disabled", "decommissioned"
	RateSpent         bool
	Brake             bool
	Pressure          bool
	RecoveryHold      bool
	BaseTooLarge      bool
	WarningPastDue    bool
	RetryAfterSeconds int // defaults to 60 for 429 and 30 for recovery hold
}

// ChainSnapshot exposes observable cloud state for vector conformance checks.
type ChainSnapshot struct {
	ChainID          replica.ChainID
	Status           string // "issued", "open", "superseded", "deleted"
	SupersededBy     replica.ChainID
	RetentionEndsAt  time.Time
	ExtendedByFork   bool
	RestoreGraceEnd  time.Time
	IssuedGen        int
	BoundPredecessor replica.ChainID
	HighestSeq       *uint64
	RecordedObjects  map[uint64]replica.Digest
}

// StateSnapshot exposes the full cloud state for vector assertions.
type StateSnapshot struct {
	Now                 time.Time
	Generation          int
	GenHasBaseline      bool
	CurrentChain        replica.ChainID
	ExpectedPredecessor replica.ChainID
	ForkState           bool
	ForkUntil           time.Time
	LastForkNotice      bool
	LastAtRiskNotice    bool
	Chains              []ChainSnapshot
}

type issuedObj struct {
	kind        string
	paddedBytes int64
	sha256      replica.Digest
	contentMD5  string
	landed      bool
	versionID   string
	body        []byte
	recorded    bool
	recordedAt  time.Time
}

type chainRec struct {
	id              replica.ChainID
	status          string // "issued", "open", "superseded", "deleted"
	issuedGen       int
	boundPred       replica.ChainID
	supersededBy    replica.ChainID
	supersededAt    time.Time
	retentionEndsAt time.Time
	extendedByFork  bool
	graceArmed      bool
	graceUntil      time.Time
	objects         map[uint64]*issuedObj
}

// Server is a thread-safe scripted replica cloud + storage handler.
type Server struct {
	mu                  sync.Mutex
	epoch               time.Time
	now                 time.Time
	baseURL             string
	storageURL          string
	installationID      string
	installationRef     string
	deliveryCred        string
	downloadToken       string
	generation          int
	credSeq             int
	credsByToken        map[string]int
	currentCred         string
	genHasBaseline      bool
	currentChain        replica.ChainID
	expectedPred        replica.ChainID
	forkState           bool
	forkUntil           time.Time
	lastForkNotice      bool
	lastAtRiskNotice    bool
	chains              map[replica.ChainID]*chainRec
	cond                Conditions
	nextVerSeq          int
	nextPutVersion      string
	reqCounter          int
	storageAuthRejected int
	// Optional hook invoked before control/storage handling for fault tests.
	BeforeHandle func(w http.ResponseWriter, r *http.Request) bool
}

// New creates a fake cloud starting at t0 in generation 1 with valid credentials.
func New(t0 time.Time) *Server {
	s := &Server{
		epoch:           t0.UTC(),
		now:             t0.UTC(),
		installationID:  "inst_fakecloud001",
		installationRef: "hbi_fakecloud001",
		deliveryCred:    "vlbd_" + strings.Repeat("d", 43),
		downloadToken:   "vlbt_" + strings.Repeat("t", 43),
		generation:      1,
		credSeq:         1,
		credsByToken:    make(map[string]int),
		chains:          make(map[replica.ChainID]*chainRec),
	}
	s.currentCred = makeCred(1)
	s.credsByToken[s.currentCred] = 1
	return s
}

func makeCred(gen int) string {
	tag := fmt.Sprintf("gen%04d", gen)
	return "vlrc_" + tag + strings.Repeat("x", 43-len(tag))
}

func makeCredSeq(gen, seq int) string {
	tag := fmt.Sprintf("gen%04ds%04d", gen, seq)
	return "vlrc_" + tag + strings.Repeat("x", 43-len(tag))
}

func (s *Server) SetBaseURL(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.baseURL = strings.TrimRight(u, "/")
	if s.storageURL == "" {
		s.storageURL = s.baseURL
	}
}
func (s *Server) SetStorageURL(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storageURL = strings.TrimRight(u, "/")
}
func (s *Server) SetConditions(c Conditions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cond = c
}
func (s *Server) SetNextPutVersion(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextPutVersion = v
}
func (s *Server) InstallationID() string  { return s.installationID }
func (s *Server) InstallationRef() string { return s.installationRef }
func (s *Server) DeliveryCred() string    { return s.deliveryCred }
func (s *Server) DownloadToken() string   { return s.downloadToken }
func (s *Server) CurrentCred() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentCred
}
func (s *Server) CredForGen(gen int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tok, g := range s.credsByToken {
		if g == gen {
			return tok
		}
	}
	return makeCred(gen)
}
func (s *Server) RotateGeneration() (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	s.generation++
	s.genHasBaseline = false
	s.expectedPred = replica.ChainID{}
	s.currentCred = makeCred(s.generation)
	s.credsByToken[s.currentCred] = s.generation
	return s.generation, s.currentCred
}
func (s *Server) AdvanceClock(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	s.now = s.now.Add(d)
	if s.forkState && !s.now.Before(s.forkUntil) {
		s.forkState = false
		s.forkUntil = time.Time{}
	}
	for _, ch := range s.chains {
		if ch.status != "superseded" {
			continue
		}
		if !ch.graceUntil.IsZero() && !s.now.Before(ch.graceUntil) {
			ch.graceUntil = time.Time{}
		}
	}
}
func (s *Server) DeleteChain(cid replica.ChainID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	if !s.forkState {
		return false
	}
	ch := s.chains[cid]
	if ch == nil || (ch.status != "open" && ch.status != "superseded") {
		return false
	}
	ch.status = "deleted"
	if s.currentChain == cid {
		s.currentChain = replica.ChainID{}
		if s.genHasBaseline {
			s.expectedPred = cid
		} else {
			s.expectedPred = replica.ChainID{}
		}
	}
	s.cond.QuotaFull = false
	s.forkState = false
	s.forkUntil = time.Time{}
	return true
}
func (s *Server) SweepChain(cid replica.ChainID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	ch := s.chains[cid]
	if ch == nil || ch.status != "superseded" {
		return false
	}
	deadline := ch.retentionEndsAt
	if ch.graceUntil.After(deadline) {
		deadline = ch.graceUntil
	}
	if s.now.Before(deadline) {
		return false
	}
	ch.status = "deleted"
	s.cond.QuotaFull = false
	return true
}
func (s *Server) ChainStored(cid replica.ChainID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.chains[cid]
	return ch != nil && (ch.status == "open" || ch.status == "superseded")
}
func (s *Server) TouchRestore(cid replica.ChainID, isDownloadToken bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	ch := s.chains[cid]
	if ch == nil || (ch.status != "open" && ch.status != "superseded") {
		return false
	}
	s.touchLocked(ch, isDownloadToken)
	return true
}
func (s *Server) touchLocked(ch *chainRec, isDownloadToken bool) {
	if !isDownloadToken || ch.status != "superseded" {
		return
	}
	e := ch.retentionEndsAt
	capEnd := e.Add(restoreGrace)
	if s.now.Before(e.Add(-restoreGrace)) {
		return
	}
	if s.now.Before(e) {
		ch.graceArmed = true
	} else if !ch.graceArmed {
		return
	}
	want := s.now.Add(restoreGrace)
	if want.After(capEnd) {
		want = capEnd
	}
	if !s.now.Before(capEnd) {
		return
	}
	if want.After(ch.graceUntil) {
		ch.graceUntil = want
	}
}
func (s *Server) CorruptObject(cid replica.ChainID, seq uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.chains[cid]
	if ch == nil || ch.objects[seq] == nil || len(ch.objects[seq].body) == 0 {
		return false
	}
	ch.objects[seq].body[0] ^= 0xff
	return true
}
func (s *Server) StorageAuthRejections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.storageAuthRejected
}
func (s *Server) Snapshot() StateSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := StateSnapshot{
		Now:                 s.now,
		Generation:          s.generation,
		GenHasBaseline:      s.genHasBaseline,
		CurrentChain:        s.currentChain,
		ExpectedPredecessor: s.expectedPred,
		ForkState:           s.forkState,
		ForkUntil:           s.forkUntil,
		LastForkNotice:      s.lastForkNotice,
		LastAtRiskNotice:    s.lastAtRiskNotice,
	}
	for _, ch := range s.chains {
		cs := ChainSnapshot{
			ChainID:          ch.id,
			Status:           ch.status,
			SupersededBy:     ch.supersededBy,
			RetentionEndsAt:  ch.retentionEndsAt,
			ExtendedByFork:   ch.extendedByFork,
			RestoreGraceEnd:  ch.graceUntil,
			IssuedGen:        ch.issuedGen,
			BoundPredecessor: ch.boundPred,
		}
		var high uint64
		hasHigh := false
		for seq := uint64(0); ; seq++ {
			o := ch.objects[seq]
			if o == nil || !o.recorded {
				break
			}
			high, hasHigh = seq, true
		}
		if hasHigh {
			h := high
			cs.HighestSeq = &h
		}
		for seq, o := range ch.objects {
			if o.recorded {
				if cs.RecordedObjects == nil {
					cs.RecordedObjects = make(map[uint64]replica.Digest)
				}
				cs.RecordedObjects[seq] = o.sha256
			}
		}
		snap.Chains = append(snap.Chains, cs)
	}
	slices.SortFunc(snap.Chains, func(a, b ChainSnapshot) int {
		return strings.Compare(a.ChainID.String(), b.ChainID.String())
	})
	return snap
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.BeforeHandle != nil && s.BeforeHandle(w, r) {
		return
	}
	if strings.HasPrefix(r.URL.Path, "/storage/") {
		s.handleStorage(w, r)
		return
	}
	w.Header().Set("Date", s.nowTime().UTC().Format(http.TimeFormat))
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/replica/enrol":
		s.handleEnrol(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/replica/objects":
		s.handleIssue(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/replica/objects/record":
		s.handleRecord(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/replica":
		s.handleList(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/replica/objects/download":
		s.handleDownload(w, r)
	default:
		s.writeErr(w, 404, replica.CodeArchiveUnknown, "Not found", nil, 0)
	}
}
func (s *Server) nowTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}
func (s *Server) bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") || len(h) <= len("Bearer ") {
		return "", false
	}
	return strings.TrimPrefix(h, "Bearer "), true
}
func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) writeErr(w http.ResponseWriter, status int, code replica.WireCode, msg string, details map[string]string, retryAfter int) {
	s.mu.Lock()
	s.reqCounter++
	reqID := fmt.Sprintf("req_%06d", s.reqCounter)
	s.mu.Unlock()
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	env := map[string]any{"code": string(code), "message": msg, "requestId": reqID}
	if len(details) > 0 {
		env["details"] = details
	}
	s.writeJSON(w, status, map[string]any{"error": env})
}

func (s *Server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.cond.RecoveryHold {
		ra := s.retrySec(30)
		s.mu.Unlock()
		s.writeErr(w, 503, replica.CodeMaintenance, "Recovery hold active", nil, ra)
		return
	}
	s.mu.Unlock()
	tok, ok := s.bearer(r)
	if !ok {
		s.writeErr(w, 401, replica.CodeAuthenticationRequired, "Missing bearer credential", nil, 0)
		return
	}
	if !strings.HasPrefix(tok, "vlbd_") || tok != s.deliveryCred {
		s.writeErr(w, 401, replica.CodeInvalidCredential, "Unknown Delivery Credential", nil, 0)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, replica.MaxControlAnswerBytes+1))
	var req struct {
		InstallationID string `json:"installationId"`
	}
	if err != nil || int64(len(raw)) > replica.MaxControlAnswerBytes || replica.DecodeStrictRequest(replica.RouteEnrol, raw, &req) != nil || req.InstallationID != s.installationID {
		s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid installationId", map[string]string{"field": "installationId"}, 0)
		return
	}
	s.mu.Lock()
	if s.cond.NotEntitled {
		det := map[string]string{"cutoff": s.now.UTC().Format(timeFormatMs)}
		if s.cond.NotEntitledReason != "" {
			det["reason"] = s.cond.NotEntitledReason
		}
		s.mu.Unlock()
		s.writeErr(w, 403, replica.CodeNotEntitled, "Not entitled", det, 0)
		return
	}
	s.credSeq++
	s.currentCred = makeCredSeq(s.generation, s.credSeq)
	s.credsByToken[s.currentCred] = s.generation
	resp := replica.EnrolResponse{ReplicationCredential: s.currentCred, InstallationRef: s.installationRef, Generation: int64(s.generation)}
	s.mu.Unlock()
	s.writeJSON(w, 200, resp)
}

func (s *Server) retrySec(def int) int {
	if s.cond.RetryAfterSeconds > 0 {
		return s.cond.RetryAfterSeconds
	}
	return def
}
func (s *Server) enterForkLocked() {
	s.forkState = true
	s.forkUntil = s.now.Add(fullRetention)
	for _, ch := range s.chains {
		if ch.status != "superseded" {
			continue
		}
		wantEnd := ch.supersededAt.Add(fullRetention)
		if ch.retentionEndsAt.Before(wantEnd) {
			ch.retentionEndsAt = wantEnd
			ch.graceUntil = time.Time{}
			ch.graceArmed = false
		}
		ch.extendedByFork = true
	}
}
func (s *Server) hasStoredForkExtendedLocked() bool {
	for _, ch := range s.chains {
		if ch.status == "superseded" && ch.extendedByFork {
			return true
		}
	}
	return false
}
func (s *Server) checkOpRefusalLocked(isBaseIssue bool) (int, replica.WireCode, string, map[string]string, int) {
	c := s.cond
	switch {
	case isBaseIssue && c.BaseTooLarge:
		return 413, replica.CodeSizeOutOfRange, "Base object exceeds plan limit", nil, 0
	case c.QuotaFull:
		if s.forkState || s.hasStoredForkExtendedLocked() {
			s.lastAtRiskNotice = true
		}
		return 403, replica.CodeNotEntitled, "Replication storage quota reached", map[string]string{"reason": replica.ReasonReplicaQuota}, 0
	case c.NotEntitled:
		if s.forkState || s.hasStoredForkExtendedLocked() {
			s.lastAtRiskNotice = true
		}
		det := map[string]string{"cutoff": s.now.UTC().Format(timeFormatMs)}
		if c.NotEntitledReason != "" {
			det["reason"] = c.NotEntitledReason
		}
		return 403, replica.CodeNotEntitled, "Replication not entitled", det, 0
	case c.RateSpent:
		return 429, replica.CodeRateLimited, "Rate limit exceeded", nil, s.retrySec(60)
	case c.Brake:
		return 503, replica.CodeMaintenance, "Replication paused service-wide", map[string]string{"reason": replica.ReasonBrake}, 0
	case c.Pressure:
		return 503, replica.CodeMaintenance, "Storage under pressure", map[string]string{"reason": replica.ReasonPressure}, 0
	}
	return 0, "", "", nil, 0
}
func (s *Server) authWriteLocked(r *http.Request) (int, int, replica.WireCode, string, int) {
	if s.cond.RecoveryHold {
		return 0, 503, replica.CodeMaintenance, "Recovery hold active", s.retrySec(30)
	}
	tok, ok := s.bearer(r)
	if !ok {
		return 0, 401, replica.CodeAuthenticationRequired, "Missing bearer credential", 0
	}
	if !strings.HasPrefix(tok, "vlrc_") {
		return 0, 401, replica.CodeInvalidCredential, "Invalid Replication Credential", 0
	}
	gen, exists := s.credsByToken[tok]
	if !exists {
		return 0, 401, replica.CodeInvalidCredential, "Unknown Replication Credential", 0
	}
	if gen < s.generation || tok != s.currentCred {
		return 0, 401, replica.CodeCredentialRevoked, "Replication Credential revoked", 0
	}
	return gen, 0, "", "", 0
}

type writeEval struct {
	status        int
	code          replica.WireCode
	msg           string
	details       map[string]string
	retryAfter    int
	outcome       string
	versionID     string
	recordedAt    time.Time
	newlyRecorded bool
	uploadURL     string
	uploadHeaders map[string]string
}

func (s *Server) evalRecordLocked(reqGen int, cid replica.ChainID, seq uint64, digest replica.Digest, versionID string) writeEval {
	ch := s.chains[cid]
	if ch == nil {
		return writeEval{status: 404, code: replica.CodeArchiveUnknown, msg: "Unknown chain"}
	}
	if seq == 0 && ch.issuedGen > 0 && ch.issuedGen < s.generation {
		return writeEval{status: 401, code: replica.CodeCredentialRevoked, msg: "Base issued under revoked generation"}
	}
	existing := ch.objects[seq]
	if existing != nil && existing.recorded && existing.sha256 == digest {
		return writeEval{status: 200, outcome: replica.OutcomeAlreadyRecorded, versionID: existing.versionID, recordedAt: existing.recordedAt}
	}
	isSup := ch.status == "superseded" || ch.status == "deleted" || (seq > 0 && (ch.status != "open" || s.currentChain != cid))
	if isSup {
		s.enterForkLocked()
		s.lastForkNotice = true
		return writeEval{status: 409, code: replica.CodeChainSuperseded, msg: "Chain was superseded"}
	}
	if existing == nil || !existing.landed {
		return writeEval{status: 404, code: replica.CodeArchiveUnknown, msg: "Object was not uploaded"}
	}
	if (existing.recorded && existing.sha256 != digest) || existing.sha256 != digest {
		s.enterForkLocked()
		s.lastForkNotice = true
		return writeEval{status: 409, code: replica.CodeSequenceConflict, msg: "Sequence conflict"}
	}
	if existing.versionID != versionID {
		return writeEval{status: 404, code: replica.CodeArchiveUnknown, msg: "Version not found"}
	}
	if seq == 0 && ch.boundPred != s.expectedPred {
		s.enterForkLocked()
		s.lastForkNotice = true
	}
	if st, code, msg, det, ra := s.checkOpRefusalLocked(false); st != 0 {
		return writeEval{status: st, code: code, msg: msg, details: det, retryAfter: ra}
	}
	if seq == 0 {
		if !s.currentChain.IsZero() && s.currentChain != cid {
			if old := s.chains[s.currentChain]; old != nil && old.status == "open" {
				old.status = "superseded"
				old.supersededBy = cid
				old.supersededAt = s.now
				if s.forkState {
					old.retentionEndsAt = s.now.Add(fullRetention)
					old.extendedByFork = true
				} else {
					old.retentionEndsAt = s.now.Add(shortRetention)
					old.extendedByFork = false
				}
				old.graceArmed = false
				old.graceUntil = time.Time{}
			}
		}
		ch.status = "open"
		s.currentChain = cid
		s.expectedPred = cid
		s.genHasBaseline = true
	}
	existing.recorded = true
	existing.recordedAt = s.now
	return writeEval{status: 200, outcome: replica.OutcomeRecorded, versionID: existing.versionID, recordedAt: existing.recordedAt, newlyRecorded: true}
}

func (s *Server) handleIssue(w http.ResponseWriter, r *http.Request) {
	var req replica.IssueObjectRequest
	s.mu.Lock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	reqGen, st, code, msg, ra := s.authWriteLocked(r)
	s.mu.Unlock()
	if st != 0 {
		s.writeErr(w, st, code, msg, nil, ra)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, replica.MaxControlAnswerBytes+1))
	if err != nil || int64(len(raw)) > replica.MaxControlAnswerBytes || replica.DecodeStrictRequest(replica.RouteObjects, raw, &req) != nil || req.InstallationID != s.installationID || req.ChainID.IsZero() || req.PaddedBytes < 1 || req.SHA256.IsZero() {
		s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid issue request", map[string]string{"field": "body"}, 0)
		return
	}
	if (req.Kind == "base" && req.Seq != 0) || (req.Kind == "segment" && (req.Seq < 1 || req.ReplacesChainID != nil)) || (req.Kind != "base" && req.Kind != "segment") {
		s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid kind or seq", map[string]string{"field": "kind"}, 0)
		return
	}
	if req.Kind == "base" && req.EmbeddedRecord != nil && req.EmbeddedRecord.ChainID != req.ChainID {
		s.writeErr(w, 400, replica.CodeValidationFailed, "Embedded record chain mismatch", map[string]string{"field": "embeddedRecord.chainId"}, 0)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	embeddedRecorded := false
	if emb := req.EmbeddedRecord; emb != nil {
		ev := s.evalRecordLocked(reqGen, emb.ChainID, emb.Seq, emb.SHA256, emb.VersionID)
		if ev.status != 200 {
			s.mu.Unlock()
			s.writeErr(w, ev.status, ev.code, ev.msg, ev.details, ev.retryAfter)
			s.mu.Lock()
			return
		}
		embeddedRecorded = ev.newlyRecorded
	}

	ch := s.chains[req.ChainID]
	var pred replica.ChainID
	if req.ReplacesChainID != nil {
		pred = *req.ReplacesChainID
	}
	var existing *issuedObj
	if ch != nil {
		existing = ch.objects[req.Seq]
	}
	// An exact repeat of a recorded object answers already_recorded first.
	if existing != nil && existing.recorded && existing.sha256 == req.SHA256 {
		ans := map[string]any{
			"outcome":    replica.OutcomeAlreadyRecorded,
			"versionId":  existing.versionID,
			"recordedAt": existing.recordedAt.UTC().Format(timeFormatMs),
		}
		if embeddedRecorded {
			ans["embeddedRecorded"] = true
		}
		if s.cond.WarningPastDue {
			ans["warning"] = replica.WarningPastDue
		}
		s.writeJSON(w, 200, ans)
		return
	}
	isSup := (ch != nil && (ch.status == "superseded" || ch.status == "deleted")) ||
		(req.Seq > 0 && (ch == nil || ch.status != "open" || s.currentChain != req.ChainID))
	if isSup {
		s.enterForkLocked()
		s.lastForkNotice = true
		s.mu.Unlock()
		s.writeErr(w, 409, replica.CodeChainSuperseded, "Chain was superseded", nil, 0)
		s.mu.Lock()
		return
	}
	isConflict := (existing != nil && existing.sha256 != req.SHA256) ||
		(req.Seq == 0 && ch != nil && (existing == nil || !existing.recorded) && ch.boundPred != pred)
	if isConflict {
		s.enterForkLocked()
		s.lastForkNotice = true
		s.mu.Unlock()
		s.writeErr(w, 409, replica.CodeSequenceConflict, "Sequence conflict", nil, 0)
		s.mu.Lock()
		return
	}
	if req.Seq == 0 && pred != s.expectedPred {
		s.enterForkLocked()
		s.lastForkNotice = true
	}
	if st, code, msg, det, ra := s.checkOpRefusalLocked(req.Seq == 0); st != 0 {
		s.mu.Unlock()
		s.writeErr(w, st, code, msg, det, ra)
		s.mu.Lock()
		return
	}
	if ch == nil {
		ch = &chainRec{id: req.ChainID, status: "issued", issuedGen: reqGen, boundPred: pred, objects: make(map[uint64]*issuedObj)}
		s.chains[req.ChainID] = ch
	}
	if existing == nil {
		ch.objects[req.Seq] = &issuedObj{kind: req.Kind, paddedBytes: req.PaddedBytes, sha256: req.SHA256, contentMD5: req.ContentMD5}
	}
	uploadURL := fmt.Sprintf("%s/storage/%s/%d?sig=put_secret_token", s.storageURL, req.ChainID.String(), req.Seq)
	ans := map[string]any{
		"outcome":   replica.OutcomePut,
		"uploadUrl": uploadURL,
		"expiresAt": s.now.Add(15 * time.Minute).UTC().Format(timeFormatMs),
		"uploadHeaders": map[string]string{
			"content-length": strconv.FormatInt(req.PaddedBytes, 10),
			"content-md5":    req.ContentMD5,
		},
	}
	if embeddedRecorded {
		ans["embeddedRecorded"] = true
	}
	if s.cond.WarningPastDue {
		ans["warning"] = replica.WarningPastDue
	}
	s.writeJSON(w, 200, ans)
}

func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request) {
	var req replica.RecordObjectRequest
	s.mu.Lock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	reqGen, st, code, msg, ra := s.authWriteLocked(r)
	s.mu.Unlock()
	if st != 0 {
		s.writeErr(w, st, code, msg, nil, ra)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, replica.MaxControlAnswerBytes+1))
	if err != nil || int64(len(raw)) > replica.MaxControlAnswerBytes || replica.DecodeStrictRequest(replica.RouteRecord, raw, &req) != nil || req.InstallationID != s.installationID || req.ChainID.IsZero() || req.SHA256.IsZero() || req.VersionID == "" {
		s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid record request", map[string]string{"field": "body"}, 0)
		return
	}
	s.mu.Lock()
	ev := s.evalRecordLocked(reqGen, req.ChainID, req.Seq, req.SHA256, req.VersionID)
	warn := s.cond.WarningPastDue
	s.mu.Unlock()
	if ev.status != 200 {
		s.writeErr(w, ev.status, ev.code, ev.msg, ev.details, ev.retryAfter)
		return
	}
	ans := map[string]any{
		"outcome":    ev.outcome,
		"versionId":  ev.versionID,
		"recordedAt": ev.recordedAt.UTC().Format(timeFormatMs),
	}
	if warn {
		ans["warning"] = replica.WarningPastDue
	}
	s.writeJSON(w, 200, ans)
}

func (s *Server) authReadLocked(r *http.Request) (bool, int, replica.WireCode, string, int) {
	if s.cond.RecoveryHold {
		return false, 503, replica.CodeMaintenance, "Recovery hold active", s.retrySec(30)
	}
	tok, ok := s.bearer(r)
	if !ok {
		return false, 401, replica.CodeAuthenticationRequired, "Missing bearer credential", 0
	}
	if tok == s.downloadToken {
		return true, 0, "", "", 0
	}
	if gen, exists := s.credsByToken[tok]; exists {
		if gen < s.generation {
			return false, 401, replica.CodeCredentialRevoked, "Replication Credential revoked", 0
		}
		return false, 0, "", "", 0
	}
	return false, 401, replica.CodeInvalidCredential, "Unknown credential", 0
}
func (s *Server) isVisibleLocked(ch *chainRec) bool {
	if ch.status == "open" {
		return true
	}
	if ch.status != "superseded" {
		return false
	}
	deadline := ch.retentionEndsAt
	if ch.graceUntil.After(deadline) {
		deadline = ch.graceUntil
	}
	return s.now.Before(deadline)
}

// visibleChainsLocked implements the service's read scoping and ordering:
// open chains first (chainId asc), then superseded chains by supersededAt desc,
// chainId asc. A vlrc_ read sees the open chain plus only the newest superseded
// chain; a vlbt_ download token sees every stored visible chain.
func (s *Server) visibleChainsLocked(isDL bool) []*chainRec {
	var open, superseded []*chainRec
	for _, ch := range s.chains {
		if !s.isVisibleLocked(ch) {
			continue
		}
		if ch.status == "open" {
			open = append(open, ch)
		} else {
			superseded = append(superseded, ch)
		}
	}
	slices.SortFunc(open, func(a, b *chainRec) int { return strings.Compare(a.id.String(), b.id.String()) })
	slices.SortFunc(superseded, func(a, b *chainRec) int {
		if !a.supersededAt.Equal(b.supersededAt) {
			if a.supersededAt.After(b.supersededAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.id.String(), b.id.String())
	})
	if !isDL && len(superseded) > 1 {
		superseded = superseded[:1]
	}
	return append(open, superseded...)
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	isDL, st, code, msg, ra := s.authReadLocked(r)
	if st != 0 {
		s.mu.Unlock()
		s.writeErr(w, st, code, msg, nil, ra)
		return
	}
	limit := 100
	if ls := r.URL.Query().Get("limit"); ls != "" {
		n, err := strconv.Atoi(ls)
		if err != nil || n < 1 || n > 100 {
			s.mu.Unlock()
			s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid limit", map[string]string{"field": "limit"}, 0)
			return
		}
		limit = n
	}
	offset := 0
	if cur := r.URL.Query().Get("cursor"); cur != "" {
		raw, err := base64.RawURLEncoding.DecodeString(cur)
		n, perr := strconv.Atoi(string(raw))
		if err != nil || perr != nil || n < 0 {
			s.mu.Unlock()
			s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid cursor", map[string]string{"field": "cursor"}, 0)
			return
		}
		offset = n
	}

	visible := s.visibleChainsLocked(isDL)
	for _, ch := range visible {
		s.touchLocked(ch, isDL)
	}
	type flatObj struct {
		chain *chainRec
		seq   uint64
		obj   *issuedObj
	}
	var all []flatObj
	for _, ch := range visible {
		var seqs []uint64
		for seq, o := range ch.objects {
			if o.recorded {
				seqs = append(seqs, seq)
			}
		}
		slices.Sort(seqs)
		for _, seq := range seqs {
			all = append(all, flatObj{ch, seq, ch.objects[seq]})
		}
	}
	if offset > len(all) {
		offset = len(all)
	}
	end := min(offset+limit, len(all))
	page := all[offset:end]
	nextCur := ""
	if end < len(all) {
		nextCur = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	byChain := map[replica.ChainID]*replica.ListedChain{}
	var ordered []replica.ChainID
	for _, item := range page {
		lc := byChain[item.chain.id]
		if lc == nil {
			var hi uint64
			for seq, o := range item.chain.objects {
				if o.recorded && seq > hi {
					hi = seq
				}
			}
			lc = &replica.ListedChain{ChainID: item.chain.id, Status: item.chain.status, HighestSeq: hi, Objects: []replica.ListedObject{}}
			if item.chain.status == "superseded" {
				sb := item.chain.supersededBy
				lc.SupersededBy = &sb
				lc.RetentionEndsAt = item.chain.retentionEndsAt.UTC().Format(timeFormatMs)
			}
			byChain[item.chain.id] = lc
			ordered = append(ordered, item.chain.id)
		}
		lc.Objects = append(lc.Objects, replica.ListedObject{
			Seq: item.seq, Kind: item.obj.kind, PaddedBytes: item.obj.paddedBytes,
			SHA256: item.obj.sha256, ContentMD5: item.obj.contentMD5,
			VersionID: item.obj.versionID, RecordedAt: item.obj.recordedAt.UTC().Format(timeFormatMs),
		})
	}
	chains := make([]map[string]any, 0, len(ordered))
	for _, id := range ordered {
		lc := byChain[id]
		cm := map[string]any{
			"chainId":    lc.ChainID.String(),
			"status":     lc.Status,
			"highestSeq": lc.HighestSeq,
			"objects":    lc.Objects,
		}
		if lc.SupersededBy != nil {
			cm["supersededBy"] = lc.SupersededBy.String()
		}
		if lc.RetentionEndsAt != "" {
			cm["retentionEndsAt"] = lc.RetentionEndsAt
		}
		chains = append(chains, cm)
	}
	ans := map[string]any{"forkState": s.forkState, "chains": chains}
	if nextCur != "" {
		ans["nextCursor"] = nextCur
	}
	s.mu.Unlock()
	s.writeJSON(w, 200, ans)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.lastForkNotice, s.lastAtRiskNotice = false, false
	isDL, st, code, msg, ra := s.authReadLocked(r)
	s.mu.Unlock()
	if st != 0 {
		s.writeErr(w, st, code, msg, nil, ra)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, replica.MaxControlAnswerBytes+1))
	var req replica.DownloadObjectRequest
	if err != nil || int64(len(raw)) > replica.MaxControlAnswerBytes || replica.DecodeStrictRequest(replica.RouteDownload, raw, &req) != nil || req.ChainID.IsZero() {
		s.writeErr(w, 400, replica.CodeValidationFailed, "Invalid download request", map[string]string{"field": "body"}, 0)
		return
	}
	s.mu.Lock()
	var ch *chainRec
	for _, cand := range s.visibleChainsLocked(isDL) {
		if cand.id == req.ChainID {
			ch = cand
			break
		}
	}
	if ch == nil {
		s.mu.Unlock()
		s.writeErr(w, 404, replica.CodeArchiveUnknown, "Chain not found", nil, 0)
		return
	}
	obj := ch.objects[req.Seq]
	if obj == nil || !obj.recorded || (req.VersionID != "" && obj.versionID != req.VersionID) {
		s.mu.Unlock()
		s.writeErr(w, 404, replica.CodeArchiveUnknown, "Object not found", nil, 0)
		return
	}
	s.touchLocked(ch, isDL)
	ans := replica.DownloadObjectResponse{
		DownloadURL: fmt.Sprintf("%s/storage/%s/%d?sig=get_secret_token&versionId=%s", s.storageURL, req.ChainID.String(), req.Seq, url.QueryEscape(obj.versionID)),
		ExpiresAt:   s.now.Add(15 * time.Minute).UTC().Format(timeFormatMs),
		VersionID:   obj.versionID,
		PaddedBytes: obj.paddedBytes,
		SHA256:      obj.sha256,
		ContentMD5:  obj.contentMD5,
	}
	s.mu.Unlock()
	s.writeJSON(w, 200, ans)
}

func (s *Server) handleStorage(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 {
		s.mu.Lock()
		s.storageAuthRejected++
		s.mu.Unlock()
		http.Error(w, "forbidden auth header on storage", http.StatusBadRequest)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/storage/"), "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	cid, err := replica.ParseChainID(parts[0])
	seq, serr := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || serr != nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		sum := md5.Sum(body)
		gotMD5 := base64.StdEncoding.EncodeToString(sum[:])
		if r.Header.Get("Content-MD5") != gotMD5 {
			http.Error(w, "content-md5 mismatch", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.lastForkNotice, s.lastAtRiskNotice = false, false
		ch := s.chains[cid]
		var obj *issuedObj
		if ch != nil {
			obj = ch.objects[seq]
		}
		if obj == nil || int64(len(body)) != obj.paddedBytes || obj.contentMD5 != gotMD5 {
			s.mu.Unlock()
			http.Error(w, "object mismatch", http.StatusBadRequest)
			return
		}
		vid := s.nextPutVersion
		s.nextPutVersion = ""
		if vid == "" {
			s.nextVerSeq++
			vid = fmt.Sprintf("v:%s:%d:%d", cid.String()[:8], seq, s.nextVerSeq)
		}
		obj.landed = true
		obj.versionID = vid
		obj.body = bytes.Clone(body)
		s.mu.Unlock()
		w.Header().Set("x-amz-version-id", vid)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		s.mu.Lock()
		s.lastForkNotice, s.lastAtRiskNotice = false, false
		ch := s.chains[cid]
		var body []byte
		var version string
		if ch != nil && ch.objects[seq] != nil && ch.objects[seq].landed {
			body = bytes.Clone(ch.objects[seq].body)
			version = ch.objects[seq].versionID
		}
		s.mu.Unlock()
		if body == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Amz-Version-Id", version)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// PayloadMeta computes deterministic SHA-256 and base64 MD5 for a test payload.
func PayloadMeta(payload []byte) (int64, replica.Digest, string) {
	sh := sha256.Sum256(payload)
	m := md5.Sum(payload)
	return int64(len(payload)), replica.Digest(sh), base64.StdEncoding.EncodeToString(m[:])
}

// DeterministicChainID maps a symbolic vector label like "A" to a non-zero 32-hex ChainID.
func DeterministicChainID(label string) replica.ChainID {
	sum := sha256.Sum256([]byte("chain:" + label))
	var cid replica.ChainID
	copy(cid[:], sum[:16])
	if cid.IsZero() {
		cid[0] = 1
	}
	return cid
}

// DeterministicPayload maps a symbolic vector digest label like "sha256:A0" to a deterministic byte payload.
func DeterministicPayload(label string) []byte {
	return []byte("replica-vector-payload:" + hex.EncodeToString([]byte(label)))
}
