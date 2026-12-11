// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	RouteEnrol, RouteObjects, RouteRecord, RouteList, RouteDownload, RouteUpload, RouteFetch         WireRoute     = "replica-enrol", "replica-objects", "replica-record", "replica-list", "replica-download", "replica-upload", "replica-fetch"
	CodeMaintenance, CodeAuthenticationRequired, CodeInvalidCredential, CodeCredentialRevoked        WireCode      = "MAINTENANCE", "AUTHENTICATION_REQUIRED", "INVALID_CREDENTIAL", "CREDENTIAL_REVOKED"
	CodeValidationFailed, CodeArchiveUnknown, CodeChainSuperseded, CodeSequenceConflict              WireCode      = "VALIDATION_FAILED", "ARCHIVE_UNKNOWN", "CHAIN_SUPERSEDED", "SEQUENCE_CONFLICT"
	CodeSizeOutOfRange, CodeNotEntitled, CodeRateLimited, CodeInternal                               WireCode      = "SIZE_OUT_OF_RANGE", "NOT_ENTITLED", "RATE_LIMITED", "INTERNAL"
	OutcomePut, OutcomeRecorded, OutcomeAlreadyRecorded, WarningPastDue                                            = "put", "recorded", "already_recorded", "past_due"
	ReasonReplicaQuota, ReasonReplicationDisabled, ReasonDecommissioned, ReasonBrake, ReasonPressure string        = "replica_quota", "replication_disabled", "decommissioned", "brake", "pressure"
	ReasonOther                                                                                      string        = "other"
	MaxControlAnswerBytes, MaxListAnswerBytes, MaxCursorBytes, MaxVersionIDUTF16                                   = 64 << 10, 1 << 20, 4096, 200
	MaxWireInt                                                                                       uint64        = 1<<53 - 1
	RetryAfter503Max, RetryAfter429Max, DefaultStallTimeout, TransferBaseTimeout                                   = 300 * time.Second, 24 * time.Hour, 60 * time.Second, 10 * time.Minute
	TransferPerChunkBytes                                                                            int64         = 256 << 10
	ErrKindWire, ErrKindMalformed, ErrKindTransport, ErrKindNotSent                                  WireErrorKind = 1, 2, 3, 4
)

// ReasonDownloadDigestMismatch identifies a complete download whose digest failed verification.
const ReasonDownloadDigestMismatch = "downloaded payload digest mismatch"

var (
	wireInstRefRe      = regexp.MustCompile(`^hbi_[A-Za-z0-9_-]{1,96}$`)
	wireCredRe         = regexp.MustCompile(`^vlrc_[A-Za-z0-9_-]{43}$`)
	wireMD5Re          = regexp.MustCompile(`^[A-Za-z0-9+/]{22}==$`)
	wireTimeMsRe       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
	wireFieldRe        = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,63}$`)
	wireAllowedReasons = map[string]bool{
		ReasonReplicaQuota: true, ReasonReplicationDisabled: true, ReasonDecommissioned: true, ReasonBrake: true, ReasonPressure: true,
	}
	wireStatusByCode = map[WireCode]int{
		CodeMaintenance: 503, CodeAuthenticationRequired: 401, CodeInvalidCredential: 401, CodeCredentialRevoked: 401,
		CodeValidationFailed: 400, CodeArchiveUnknown: 404, CodeChainSuperseded: 409, CodeSequenceConflict: 409,
		CodeSizeOutOfRange: 413, CodeNotEntitled: 403, CodeRateLimited: 429, CodeInternal: 500,
	}
	wireCodeSentence = map[WireCode]string{
		CodeMaintenance: "cloud service temporarily unavailable", CodeAuthenticationRequired: "authentication required",
		CodeInvalidCredential: "credential rejected", CodeCredentialRevoked: "credential revoked",
		CodeValidationFailed: "request validation failed", CodeArchiveUnknown: "chain or object not found",
		CodeChainSuperseded: "chain superseded", CodeSequenceConflict: "sequence conflict",
		CodeSizeOutOfRange: "object size out of range", CodeNotEntitled: "replication not entitled",
		CodeRateLimited: "rate limited", CodeInternal: "cloud internal error",
	}
	specEnrol      = ws("replicationCredential installationRef generation", "", nil)
	specRecord     = ws("outcome versionId recordedAt", "warning", nil)
	specDownload   = ws("downloadUrl expiresAt versionId paddedBytes sha256 contentMd5", "", nil)
	specIssue      = ws("outcome", "uploadUrl expiresAt uploadHeaders versionId recordedAt embeddedRecorded warning", map[string]*wireSpec{"uploadHeaders": ws("content-length content-md5", "", nil)})
	specList       = ws("forkState chains", "nextCursor", map[string]*wireSpec{"chains": {arr: ws("chainId status highestSeq objects", "supersededBy retentionEndsAt", map[string]*wireSpec{"objects": {arr: ws("seq kind paddedBytes sha256 contentMd5 versionId recordedAt", "", nil)}})}})
	specErr        = ws("error", "", map[string]*wireSpec{"error": ws("code message requestId", "details", map[string]*wireSpec{"details": {opt: strings.Fields("reason field cutoff"), nonEmpty: true}})})
	specReqByRoute = map[WireRoute]*wireSpec{
		RouteEnrol:    ws("installationId", "", nil),
		RouteObjects:  ws("installationId chainId kind seq paddedBytes sha256 contentMd5", "replacesChainId embeddedRecord", map[string]*wireSpec{"embeddedRecord": ws("chainId seq sha256 versionId", "", nil)}),
		RouteRecord:   ws("installationId chainId seq sha256 versionId", "", nil),
		RouteDownload: ws("chainId seq", "versionId", nil),
	}
)

type (
	WireRoute     string
	WireCode      string
	WireErrorKind int
	HTTPDoer      interface {
		Do(*http.Request) (*http.Response, error)
	}
	// WireError describes a failed replica call using closed sentences only (never URLs, secrets, or cloud text).
	WireError struct {
		Kind                                      WireErrorKind
		Route                                     WireRoute
		Code                                      WireCode
		Status                                    int
		Reason, Field, Cutoff, RequestID, Message string
		RetryAfter                                time.Duration
	}
	EmbeddedRecord struct {
		ChainID   ChainID `json:"chainId"`
		Seq       uint64  `json:"seq"`
		SHA256    Digest  `json:"sha256"`
		VersionID string  `json:"versionId"`
	}
	IssueObjectRequest struct {
		InstallationID  string          `json:"installationId"`
		ChainID         ChainID         `json:"chainId"`
		Kind            string          `json:"kind"`
		Seq             uint64          `json:"seq"`
		PaddedBytes     int64           `json:"paddedBytes"`
		SHA256          Digest          `json:"sha256"`
		ContentMD5      string          `json:"contentMd5"`
		ReplacesChainID *ChainID        `json:"replacesChainId,omitempty"`
		EmbeddedRecord  *EmbeddedRecord `json:"embeddedRecord,omitempty"`
	}
	RecordObjectRequest struct {
		InstallationID string `json:"installationId"`
		EmbeddedRecord
	}
	DownloadObjectRequest struct {
		ChainID   ChainID `json:"chainId"`
		Seq       uint64  `json:"seq"`
		VersionID string  `json:"versionId,omitempty"`
	}
	EnrolResponse struct {
		ReplicationCredential string `json:"replicationCredential"`
		InstallationRef       string `json:"installationRef"`
		Generation            int64  `json:"generation"`
	}
	IssueObjectResponse struct {
		Outcome          string            `json:"outcome"`
		UploadURL        string            `json:"uploadUrl"`
		ExpiresAt        string            `json:"expiresAt"`
		UploadHeaders    map[string]string `json:"uploadHeaders"`
		VersionID        string            `json:"versionId"`
		RecordedAt       string            `json:"recordedAt"`
		EmbeddedRecorded bool              `json:"embeddedRecorded"`
		Warning          string            `json:"warning"`
	}
	RecordObjectResponse struct {
		Outcome    string `json:"outcome"`
		VersionID  string `json:"versionId"`
		RecordedAt string `json:"recordedAt"`
		Warning    string `json:"warning"`
	}
	ListedObject struct {
		Seq         uint64 `json:"seq"`
		Kind        string `json:"kind"`
		PaddedBytes int64  `json:"paddedBytes"`
		SHA256      Digest `json:"sha256"`
		ContentMD5  string `json:"contentMd5"`
		VersionID   string `json:"versionId"`
		RecordedAt  string `json:"recordedAt"`
	}
	ListedChain struct {
		ChainID         ChainID        `json:"chainId"`
		Status          string         `json:"status"`
		SupersededBy    *ChainID       `json:"supersededBy"`
		RetentionEndsAt string         `json:"retentionEndsAt"`
		HighestSeq      uint64         `json:"highestSeq"`
		Objects         []ListedObject `json:"objects"`
	}
	ListResponse struct {
		ForkState  bool          `json:"forkState"`
		Chains     []ListedChain `json:"chains"`
		NextCursor string        `json:"nextCursor"`
	}
	DownloadObjectResponse struct {
		DownloadURL string `json:"downloadUrl"`
		ExpiresAt   string `json:"expiresAt"`
		VersionID   string `json:"versionId"`
		PaddedBytes int64  `json:"paddedBytes"`
		SHA256      Digest `json:"sha256"`
		ContentMD5  string `json:"contentMd5"`
	}
	Client struct {
		Endpoint, UserAgent string
		Control, Storage    HTTPDoer
		Now                 func() time.Time
		OnDate              func(time.Time)
		StallTimeout        time.Duration
		StallTick           func(time.Duration) (<-chan time.Time, func())
	}
	wireSpec struct {
		req, opt []string
		sub      map[string]*wireSpec
		arr      *wireSpec
		nonEmpty bool
	}
	watchedReader struct {
		r       io.Reader
		now     func() time.Time
		last    atomic.Int64
		stalled atomic.Bool
	}
)

func ws(req, opt string, sub map[string]*wireSpec) *wireSpec {
	return &wireSpec{req: strings.Fields(req), opt: strings.Fields(opt), sub: sub}
}
func (e *WireError) Error() string {
	switch e.Kind {
	case ErrKindWire:
		if s := wireCodeSentence[e.Code]; s != "" {
			return fmt.Sprintf("replica %s: %s", e.Route, s)
		}
		return fmt.Sprintf("replica %s: cloud refused request", e.Route)
	case ErrKindNotSent:
		return fmt.Sprintf("replica %s: request not sent (%s)", e.Route, e.Reason)
	case ErrKindMalformed:
		return fmt.Sprintf("replica %s: malformed response (%s)", e.Route, e.Reason)
	default:
		return fmt.Sprintf("replica %s: HTTP %d (%s)", e.Route, e.Status, e.Reason)
	}
}
func IsWireCode(err error, code WireCode) bool {
	var we *WireError
	return errors.As(err, &we) && we.Kind == ErrKindWire && we.Code == code
}
func IsNotSent(err error) bool {
	var we *WireError
	return errors.As(err, &we) && we.Kind == ErrKindNotSent
}
func malformedErr(route WireRoute, status int, reason string) *WireError {
	return &WireError{Kind: ErrKindMalformed, Route: route, Status: status, Reason: reason}
}
func notSentErr(route WireRoute, reason string) *WireError {
	return &WireError{Kind: ErrKindNotSent, Route: route, Reason: reason}
}

// TransferDeadline returns the per-call storage transfer deadline: 10 minutes plus 1 second per 256 KiB.
func TransferDeadline(size int64) time.Duration {
	if size <= 0 {
		return TransferBaseTimeout
	}
	chunks := size / TransferPerChunkBytes
	if chunks >= int64((time.Duration(1<<62)-TransferBaseTimeout)/time.Second) {
		return time.Duration(1 << 62)
	}
	return TransferBaseTimeout + time.Duration(chunks)*time.Second
}
func (w *watchedReader) touch() { w.last.Store(w.now().UnixNano()) }
func (w *watchedReader) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.touch()
	}
	return n, err
}
func (w *watchedReader) watch(ctx context.Context, cancel func(), stall time.Duration, tickFn func(time.Duration) (<-chan time.Time, func())) func() {
	w.touch()
	done := make(chan struct{})
	go func() {
		var ch <-chan time.Time
		var stop func()
		if tickFn != nil {
			ch, stop = tickFn(min(stall/4, time.Second))
		} else {
			t := time.NewTicker(min(stall/4, time.Second))
			ch, stop = t.C, t.Stop
		}
		defer stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ch:
				if w.now().Sub(time.Unix(0, w.last.Load())) > stall {
					w.stalled.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	return func() { close(done) }
}
func decodeStrictWire(raw []byte, spec *wireSpec, dst any) (map[string]json.RawMessage, error) {
	if m, err := checkWireObj(raw, spec); len(raw) == 0 || !utf8.Valid(raw) || err != nil {
		return nil, ErrFormat
	} else {
		return m, json.Unmarshal(raw, dst)
	}
}

// DecodeStrictRequest strictly decodes a JSON request body for route.
func DecodeStrictRequest(route WireRoute, raw []byte, dst any) error {
	spec := specReqByRoute[route]
	if spec == nil {
		return ErrFormat
	}
	_, err := decodeStrictWire(raw, spec, dst)
	return err
}
func checkWireObj(b []byte, sp *wireSpec) (map[string]json.RawMessage, error) {
	m, err := decodeStrictObject(b)
	if err != nil || !checkObjectKeys(m, sp.req, sp.opt) || (sp.nonEmpty && len(m) == 0) {
		return nil, ErrFormat
	}
	for k, v := range m {
		if len(v) == 0 || bytes.Equal(v, []byte("null")) || (sp.nonEmpty && bytes.Equal(v, []byte(`""`))) {
			return nil, ErrFormat
		}
		if sub := sp.sub[k]; sub == nil {
			if _, ok := parseUintRange(v, MaxWireInt); v[0] != '"' && !bytes.Equal(v, []byte("true")) && !bytes.Equal(v, []byte("false")) && !ok {
				return nil, ErrFormat
			}
		} else if sub.arr != nil {
			var elems []json.RawMessage
			if v[0] != '[' || json.Unmarshal(v, &elems) != nil {
				return nil, ErrFormat
			}
			for _, e := range elems {
				if _, err := checkWireObj(bytes.TrimSpace(e), sub.arr); err != nil {
					return nil, err
				}
			}
		} else if _, err := checkWireObj(v, sub); err != nil {
			return nil, err
		}
	}
	return m, nil
}
func validWireTS(s string) bool {
	_, err := time.Parse(time.RFC3339Nano, s)
	return wireTimeMsRe.MatchString(s) && err == nil
}
func DecodeEnrolResponse(raw []byte) (EnrolResponse, error) {
	var out EnrolResponse
	if _, err := decodeStrictWire(raw, specEnrol, &out); err != nil || !wireCredRe.MatchString(out.ReplicationCredential) || !wireInstRefRe.MatchString(out.InstallationRef) || out.Generation < 1 {
		return EnrolResponse{}, malformedErr(RouteEnrol, 200, "invalid enrol response")
	}
	return out, nil
}
func DecodeIssueObjectResponse(raw []byte) (IssueObjectResponse, error) {
	var out IssueObjectResponse
	top, err := decodeStrictWire(raw, specIssue, &out)
	if err != nil || (top["warning"] != nil && out.Warning != WarningPastDue) {
		return IssueObjectResponse{}, malformedErr(RouteObjects, 200, "invalid issue response")
	}
	if out.Outcome == OutcomePut {
		cl, cm := out.UploadHeaders["content-length"], out.UploadHeaders["content-md5"]
		if n, perr := strconv.ParseInt(cl, 10, 64); !checkObjectKeys(top, []string{"outcome", "uploadUrl", "expiresAt", "uploadHeaders"}, []string{"embeddedRecorded", "warning"}) || !ValidHTTPSURL(out.UploadURL) || !validWireTS(out.ExpiresAt) || perr != nil || n < 1 || uint64(n) > MaxWireInt || strconv.FormatInt(n, 10) != cl || !wireMD5Re.MatchString(cm) {
			return IssueObjectResponse{}, malformedErr(RouteObjects, 200, "invalid put issue response")
		}
		return out, nil
	}
	if out.Outcome != OutcomeAlreadyRecorded || !checkObjectKeys(top, []string{"outcome", "versionId", "recordedAt"}, []string{"embeddedRecorded", "warning"}) || !validVersionIDString(out.VersionID) || !validWireTS(out.RecordedAt) {
		return IssueObjectResponse{}, malformedErr(RouteObjects, 200, "invalid already_recorded response")
	}
	return out, nil
}
func DecodeRecordObjectResponse(raw []byte) (RecordObjectResponse, error) {
	var out RecordObjectResponse
	top, err := decodeStrictWire(raw, specRecord, &out)
	if err != nil || (out.Outcome != OutcomeRecorded && out.Outcome != OutcomeAlreadyRecorded) || !validVersionIDString(out.VersionID) || !validWireTS(out.RecordedAt) || (top["warning"] != nil && out.Warning != WarningPastDue) {
		return RecordObjectResponse{}, malformedErr(RouteRecord, 200, "invalid record response")
	}
	return out, nil
}
func DecodeListResponse(raw []byte) (ListResponse, error) {
	var out ListResponse
	top, err := decodeStrictWire(raw, specList, &out)
	if err != nil || (top["nextCursor"] != nil && (out.NextCursor == "" || len(out.NextCursor) > MaxCursorBytes)) {
		return ListResponse{}, malformedErr(RouteList, 200, "invalid list response")
	}
	for _, c := range out.Chains {
		if c.ChainID.IsZero() || (c.Status != "open" && c.Status != "superseded") || (c.SupersededBy != nil && (c.SupersededBy.IsZero() || c.Status != "superseded")) || (c.RetentionEndsAt != "" && !validWireTS(c.RetentionEndsAt)) {
			return ListResponse{}, malformedErr(RouteList, 200, "invalid listed chain")
		}
		for _, o := range c.Objects {
			if o.PaddedBytes < 1 || o.SHA256.IsZero() || !wireMD5Re.MatchString(o.ContentMD5) || !validVersionIDString(o.VersionID) || !validWireTS(o.RecordedAt) || !((o.Kind == "base" && o.Seq == 0) || (o.Kind == "segment" && o.Seq >= 1)) {
				return ListResponse{}, malformedErr(RouteList, 200, "invalid listed object")
			}
		}
	}
	return out, nil
}
func DecodeDownloadObjectResponse(raw []byte) (DownloadObjectResponse, error) {
	var out DownloadObjectResponse
	if _, err := decodeStrictWire(raw, specDownload, &out); err != nil || !ValidHTTPSURL(out.DownloadURL) || !validWireTS(out.ExpiresAt) || !validVersionIDString(out.VersionID) || out.PaddedBytes < 1 || out.SHA256.IsZero() || !wireMD5Re.MatchString(out.ContentMD5) {
		return DownloadObjectResponse{}, malformedErr(RouteDownload, 200, "invalid download response")
	}
	return out, nil
}

// ClassifyErrorResponse parses Retry-After only on 429 (1s..24h) and 503 without details.reason (1s..300s).
func ClassifyErrorResponse(route WireRoute, status int, header http.Header, body []byte, now time.Time) *WireError {
	if status >= 300 && status < 400 {
		return &WireError{Kind: ErrKindTransport, Route: route, Status: status, Reason: "redirect refused"}
	}
	var env struct {
		Error struct {
			Code, Message, RequestID string
			Details                  *struct{ Reason, Field, Cutoff string }
		}
	}
	if _, err := decodeStrictWire(body, specErr, &env); err != nil || env.Error.Code == "" || env.Error.Message == "" || env.Error.RequestID == "" {
		return &WireError{Kind: ErrKindTransport, Route: route, Status: status, Reason: "non-envelope error response", RetryAfter: retryAfterFor(status, header, now)}
	}
	code := WireCode(env.Error.Code)
	if want, known := wireStatusByCode[code]; !known {
		return &WireError{Kind: ErrKindTransport, Route: route, Status: status, Reason: "unknown error code"}
	} else if status != want {
		return malformedErr(route, status, "error code does not match HTTP status")
	}
	we := &WireError{Kind: ErrKindWire, Route: route, Code: code, Status: status, RequestID: env.Error.RequestID, Message: env.Error.Message}
	if d := env.Error.Details; d != nil {
		if d.Cutoff != "" && !validWireTS(d.Cutoff) {
			return malformedErr(route, status, "invalid error details")
		}
		if d.Reason != "" {
			if wireAllowedReasons[d.Reason] {
				we.Reason = d.Reason
			} else {
				we.Reason = ReasonOther
			}
		}
		if wireFieldRe.MatchString(d.Field) {
			we.Field = d.Field
		}
		we.Cutoff = d.Cutoff
	}
	if code == CodeRateLimited || (code == CodeMaintenance && we.Reason == "") {
		we.RetryAfter = retryAfterFor(status, header, now)
	}
	return we
}
func retryAfterFor(status int, h http.Header, now time.Time) time.Duration {
	if (status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable) || h == nil || len(h.Values("Retry-After")) != 1 {
		return 0
	}
	maxWait := RetryAfter503Max
	if status == http.StatusTooManyRequests {
		maxWait = RetryAfter429Max
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs >= int64(maxWait/time.Second) {
			return maxWait
		}
		if secs <= 1 {
			return time.Second
		}
		return time.Duration(secs) * time.Second
	} else if errors.Is(err, strconv.ErrRange) && len(v) > 0 && v[0] >= '0' && v[0] <= '9' {
		return maxWait
	} else if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), time.Second), maxWait)
	}
	return 0
}
func ValidHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return raw != "" && !strings.ContainsAny(raw, " \t\r\n") && err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Opaque == ""
}
func ValidateUploadHeaders(h map[string]string, paddedBytes int64, md5B64 string) bool {
	return len(h) == 2 && h["content-length"] == strconv.FormatInt(paddedBytes, 10) && h["content-md5"] == md5B64 && wireMD5Re.MatchString(md5B64)
}
func validVersionIDString(s string) bool {
	return s != "" && !strings.ContainsAny(s, "\r\n\x00") && len(utf16.Encode([]rune(s))) <= MaxVersionIDUTF16
}
func NewClient(c Client) (*Client, error) {
	u, err := url.Parse(c.Endpoint)
	if !ValidHTTPSURL(c.Endpoint) || err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || c.Control == nil {
		return nil, errors.New("replica: Client requires a bare https origin and Control HTTPDoer")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.StallTimeout <= 0 {
		c.StallTimeout = DefaultStallTimeout
	}
	c.Endpoint = "https://" + u.Host
	if c.UserAgent == "" {
		c.UserAgent = "varlatchd/replica"
	}
	return &c, nil
}
func (c *Client) nowFn() func() time.Time {
	if c.Now != nil {
		return c.Now
	}
	return time.Now
}
func (c *Client) stallLimit() time.Duration {
	if c.StallTimeout > 0 {
		return c.StallTimeout
	}
	return DefaultStallTimeout
}
func controlCall[T any](c *Client, ctx context.Context, route WireRoute, method, path, bearer string, payload any, limit int64, dec func([]byte) (T, error)) (T, error) {
	var zero T
	var body io.Reader
	var size int64
	ct, auth := "", ""
	if payload != nil {
		if b, err := json.Marshal(payload); err != nil {
			return zero, notSentErr(route, "cannot encode request")
		} else {
			body, size, ct = bytes.NewReader(b), int64(len(b)), "application/json"
		}
	}
	if bearer != "" {
		auth = "Bearer " + bearer
	}
	resp, err := c.doReq(ctx, route, c.Control, false, method, c.Endpoint+path, body, size, "User-Agent", c.UserAgent, "Content-Type", ct, "Authorization", auth)
	if err != nil {
		return zero, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return zero, transportFailure(route, err)
	}
	if resp.ContentLength > limit || int64(len(b)) > limit {
		return zero, malformedErr(route, resp.StatusCode, "response exceeds byte limit")
	}
	var we *WireError
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		we = ClassifyErrorResponse(route, resp.StatusCode, resp.Header, b, c.nowFn()())
	}
	if (we == nil || we.Kind == ErrKindWire) && c.OnDate != nil {
		if t, perr := http.ParseTime(resp.Header.Get("Date")); perr == nil {
			c.OnDate(t.UTC())
		}
	}
	if we != nil {
		return zero, we
	}
	return dec(b)
}
func (c *Client) Enrol(ctx context.Context, cred, installationID string) (EnrolResponse, error) {
	return controlCall(c, ctx, RouteEnrol, http.MethodPost, "/v1/replica/enrol", cred, map[string]string{"installationId": installationID}, MaxControlAnswerBytes, DecodeEnrolResponse)
}
func (c *Client) IssueObject(ctx context.Context, cred string, req IssueObjectRequest) (IssueObjectResponse, error) {
	if (req.Kind == "base" && (req.Seq != 0 || (req.EmbeddedRecord != nil && req.EmbeddedRecord.ChainID != req.ChainID))) || (req.Kind == "segment" && (req.Seq < 1 || req.ReplacesChainID != nil)) || (req.Kind != "base" && req.Kind != "segment") {
		return IssueObjectResponse{}, notSentErr(RouteObjects, "invalid issue request")
	}
	ans, err := controlCall(c, ctx, RouteObjects, http.MethodPost, "/v1/replica/objects", cred, req, MaxControlAnswerBytes, DecodeIssueObjectResponse)
	if err == nil && ans.Outcome == OutcomePut && !ValidateUploadHeaders(ans.UploadHeaders, req.PaddedBytes, req.ContentMD5) {
		return IssueObjectResponse{}, malformedErr(RouteObjects, 200, "uploadHeaders mismatch")
	}
	return ans, err
}
func (c *Client) RecordObject(ctx context.Context, cred string, req RecordObjectRequest) (RecordObjectResponse, error) {
	return controlCall(c, ctx, RouteRecord, http.MethodPost, "/v1/replica/objects/record", cred, req, MaxControlAnswerBytes, DecodeRecordObjectResponse)
}
func (c *Client) List(ctx context.Context, token string, limit int, cursor string) (ListResponse, error) {
	if limit < 0 || limit > 100 || len(cursor) > MaxCursorBytes {
		return ListResponse{}, notSentErr(RouteList, "invalid list parameters")
	}
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return controlCall(c, ctx, RouteList, http.MethodGet, strings.TrimSuffix("/v1/replica?"+q.Encode(), "?"), token, nil, MaxListAnswerBytes, DecodeListResponse)
}
func (c *Client) DownloadObject(ctx context.Context, token string, req DownloadObjectRequest) (DownloadObjectResponse, error) {
	return controlCall(c, ctx, RouteDownload, http.MethodPost, "/v1/replica/objects/download", token, req, MaxControlAnswerBytes, DecodeDownloadObjectResponse)
}
func (c *Client) UploadObject(ctx context.Context, uploadURL string, headers map[string]string, body io.ReadSeeker, size int64, contentMD5 string) (string, error) {
	h := md5.New()
	if size < 1 || uint64(size) > MaxWireInt || body == nil || !ValidateUploadHeaders(headers, size, contentMD5) || c.Storage == nil || !ValidHTTPSURL(uploadURL) {
		return "", notSentErr(RouteUpload, "invalid upload payload, headers, or URL")
	}
	if n, err := io.Copy(h, io.LimitReader(body, size+1)); err != nil || n != size || base64.StdEncoding.EncodeToString(h.Sum(nil)) != contentMD5 {
		return "", notSentErr(RouteUpload, "upload payload size or contentMd5 mismatch")
	} else if _, err := body.Seek(0, io.SeekStart); err != nil {
		return "", notSentErr(RouteUpload, "cannot rewind upload payload")
	}
	tctx, cancel := context.WithTimeout(ctx, TransferDeadline(size))
	defer cancel()
	w := &watchedReader{r: io.LimitReader(body, size), now: c.nowFn()}
	stop := w.watch(tctx, cancel, c.stallLimit(), c.StallTick)
	defer stop()
	resp, err := c.doReq(tctx, RouteUpload, c.Storage, true, http.MethodPut, uploadURL, w, size, "Content-Type", "application/octet-stream", "Content-MD5", contentMD5)
	if err != nil {
		if w.stalled.Load() {
			return "", &WireError{Kind: ErrKindTransport, Route: RouteUpload, Reason: "no progress for 60 seconds"}
		}
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxControlAnswerBytes))
	if vid := resp.Header.Get("x-amz-version-id"); validVersionIDString(vid) {
		return vid, nil
	}
	return "", malformedErr(RouteUpload, resp.StatusCode, "missing or invalid x-amz-version-id")
}
func (c *Client) DownloadTo(ctx context.Context, downloadURL string, dst io.Writer, expectedSize int64, expectedSHA256 Digest, expectedMD5 string) error {
	return c.downloadTo(ctx, downloadURL, dst, expectedSize, expectedSHA256, expectedMD5, "")
}

func (c *Client) downloadTo(ctx context.Context, downloadURL string, dst io.Writer, expectedSize int64, expectedSHA256 Digest, expectedMD5, expectedVersion string) error {
	if dst == nil || expectedSize < 1 || uint64(expectedSize) > MaxWireInt || !wireMD5Re.MatchString(expectedMD5) || expectedSHA256.IsZero() || c.Storage == nil || !ValidHTTPSURL(downloadURL) {
		return notSentErr(RouteFetch, "invalid download parameters or URL")
	}
	if expectedVersion != "" {
		u, _ := url.Parse(downloadURL)
		if !matchesStorageVersion(u, expectedVersion) {
			return notSentErr(RouteFetch, "download URL does not name exactly the listed version")
		}
	}
	tctx, cancel := context.WithTimeout(ctx, TransferDeadline(expectedSize))
	defer cancel()
	w := &watchedReader{now: c.nowFn()}
	stop := w.watch(tctx, cancel, c.stallLimit(), c.StallTick)
	defer stop()
	resp, err := c.doReq(tctx, RouteFetch, c.Storage, true, http.MethodGet, downloadURL, nil, 0)
	if err != nil {
		if w.stalled.Load() {
			return &WireError{Kind: ErrKindTransport, Route: RouteFetch, Reason: "no progress for 60 seconds"}
		}
		return err
	}
	defer resp.Body.Close()
	if expectedVersion != "" {
		if resp.StatusCode != http.StatusOK {
			return malformedErr(RouteFetch, resp.StatusCode, "versioned download did not return HTTP 200")
		}
		versions := resp.Header.Values("X-Amz-Version-Id")
		if len(versions) != 1 || versions[0] != expectedVersion {
			return malformedErr(RouteFetch, resp.StatusCode, "download response does not name exactly the listed version")
		}
		if resp.ContentLength >= 0 && resp.ContentLength != expectedSize {
			return malformedErr(RouteFetch, resp.StatusCode, "download response length differs from the listed size")
		}
	}
	w.r = resp.Body
	w.touch()
	mh, sh := md5.New(), sha256.New()
	if n, err := io.Copy(io.MultiWriter(dst, mh, sh), io.LimitReader(w, expectedSize)); err != nil {
		var pathErr *os.PathError
		if expectedVersion != "" && errors.As(err, &pathErr) {
			return fmt.Errorf("cannot write the replica object: %w", pathErr.Err)
		}
		if w.stalled.Load() {
			return &WireError{Kind: ErrKindTransport, Route: RouteFetch, Reason: "no progress for 60 seconds"}
		}
		return transportFailure(RouteFetch, err)
	} else if n != expectedSize {
		return malformedErr(RouteFetch, resp.StatusCode, "downloaded payload size mismatch")
	}
	var extra [1]byte
	if en, eerr := w.Read(extra[:]); en > 0 {
		return malformedErr(RouteFetch, resp.StatusCode, "downloaded payload exceeds expected size")
	} else if eerr != nil && !errors.Is(eerr, io.EOF) {
		if w.stalled.Load() {
			return &WireError{Kind: ErrKindTransport, Route: RouteFetch, Reason: "no progress for 60 seconds"}
		}
		return transportFailure(RouteFetch, eerr)
	}
	if base64.StdEncoding.EncodeToString(mh.Sum(nil)) != expectedMD5 || !bytes.Equal(sh.Sum(nil), expectedSHA256[:]) {
		return malformedErr(RouteFetch, resp.StatusCode, ReasonDownloadDigestMismatch)
	}
	return nil
}

func matchesStorageVersion(u *url.URL, version string) bool {
	if u.Fragment != "" {
		return false
	}
	for _, pair := range strings.Split(u.RawQuery, "&") {
		key, _, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			return false
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	versions := query["versionId"]
	return err == nil && len(versions) == 1 && versions[0] == version
}

func (c *Client) doReq(ctx context.Context, route WireRoute, doer HTTPDoer, storage bool, method, rawURL string, body io.Reader, size int64, kv ...string) (*http.Response, error) {
	if doer == nil || !ValidHTTPSURL(rawURL) {
		return nil, notSentErr(route, "invalid transport or URL")
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, notSentErr(route, "cannot build request")
	}
	req.ContentLength = size
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			req.Header.Set(kv[i], kv[i+1])
		}
	}
	resp, err := doer.Do(req)
	if err != nil {
		return nil, transportFailure(route, err)
	}
	if storage && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		resp.Body.Close()
		r := "storage rejected request"
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			r = "redirect refused"
		}
		return nil, &WireError{Kind: ErrKindTransport, Route: route, Status: resp.StatusCode, Reason: r}
	}
	return resp, nil
}
func transportFailure(route WireRoute, err error) *WireError {
	r := "connection failed"
	if errors.Is(err, context.Canceled) {
		r = "request canceled"
	} else if errors.Is(err, context.DeadlineExceeded) {
		r = "request timed out"
	}
	return &WireError{Kind: ErrKindTransport, Route: route, Reason: r}
}
