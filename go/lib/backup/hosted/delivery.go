// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// The delivery's calls and answers (protocol v1): announce, complete and
// report, authenticated by the Delivery Credential.

// The answers' statuses.
const (
	StatusUpload      = "upload"
	StatusPending     = "pending"
	StatusDelivered   = "delivered"
	StatusUploadAgain = "upload-again"
	StatusAbandoned   = "abandoned"
)

// Answer is an announce or complete answer that decoded (P3 to P7, P12).
type Answer struct {
	Status string
	// upload (P3): the presigned URL is a credential while it lives, and is
	// never logged, stored or put in an error.
	URL               string
	ExpiresAt         time.Time
	Headers           map[string]string
	RetryWindowEndsAt string
	// pending (P4): the wait asked for, Retry-After and retryAfterSeconds
	// each capped, the larger taken (C10).
	Wait time.Duration
	// delivered (P5)
	VersionID   string
	RetainUntil string
	DeliveredAt string
	// upload-again (P6), display only (D1)
	Reason string
	// abandoned (P7)
	AbandonedAt string
	// The archive row's facts, on every complete answer (P12, C2).
	Size       int64
	SHA256     string
	AnnounceID string
}

var (
	uuidPattern   = regexp.MustCompile(`^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)
	sha256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	md5Pattern    = regexp.MustCompile(`^[A-Za-z0-9+/]{22}==$`)
)

// maxRetainAhead is how far ahead a retention may end.
const maxRetainAhead = 10 * 365 * 24 * time.Hour

// maxDeliveredAhead is how far a deliveredAt may run ahead of the host's
// clock.
const maxDeliveredAhead = 5 * time.Minute

// decodeAnswer reads announce's (route announce) or complete's answer.
func decodeAnswer(route Route, status int, header http.Header, body []byte, now time.Time) (Answer, *Failure) {
	bad := func(why string) (Answer, *Failure) { return Answer{}, malformed(route, status, why) }
	n, err := parseAnswer(body)
	if err != nil {
		return bad("not one JSON object")
	}
	f := objectOf(n)
	a := Answer{Status: f.str("status", true, nil)}
	if f.err != nil {
		return bad(f.err.Error())
	}
	allowed := map[Route][]string{
		RouteAnnounce: {StatusUpload, StatusPending, StatusDelivered},
		RouteComplete: {StatusPending, StatusDelivered, StatusUploadAgain, StatusAbandoned},
	}[route]
	if !contains(allowed, a.Status) {
		return bad("an unknown status")
	}
	// pending is 202 only; every other status is 200 (C2).
	if (a.Status == StatusPending) != (status == http.StatusAccepted) || (a.Status != StatusPending && status != http.StatusOK) {
		return bad("a status that does not match the HTTP status")
	}
	switch a.Status {
	case StatusUpload:
		a.URL = f.str("url", true, func(s string) bool { return len(s) <= 8192 })
		exp := f.timestamp("expiresAt", true)
		a.RetryWindowEndsAt = f.timestamp("retryWindowEndsAt", true)
		if h, ok := f.take("headers", kindObject, true); ok {
			a.Headers = map[string]string{}
			for _, m := range h.members {
				name := strings.ToLower(m.name)
				if _, dup := a.Headers[name]; dup || m.value.kind != kindString {
					f.fail("headers", "names a header twice or has a value that is not a string")
					break
				}
				a.Headers[name] = m.value.text
			}
		}
		if f.err == nil {
			a.ExpiresAt, _ = ParseTimestamp(exp)
		}
	case StatusPending:
		a.Wait = retryAfter(header.Values("Retry-After"), now)
		if v, ok := f.take("retryAfterSeconds", kindNumber, true); ok {
			secs, valid := waitOf(v.text)
			if !valid {
				f.fail("retryAfterSeconds", "is not a non-negative number")
			} else if d := time.Duration(secs) * time.Second; d > a.Wait {
				a.Wait = d
			}
		}
	case StatusDelivered:
		a.VersionID = f.text("versionId", true, 200)
		a.RetainUntil = f.timestamp("retainUntil", true)
		a.DeliveredAt = f.timestamp("deliveredAt", true)
		if f.err == nil {
			delivered, _ := ParseTimestamp(a.DeliveredAt)
			until, _ := ParseTimestamp(a.RetainUntil)
			switch {
			case delivered.After(now.Add(maxDeliveredAhead)):
				f.fail("deliveredAt", "is ahead of this host's clock")
			case !until.After(delivered) || until.After(now.Add(maxRetainAhead)):
				f.fail("retainUntil", "is not after deliveredAt and within 10 years")
			}
		}
	case StatusUploadAgain:
		a.Reason = Display(f.str("reason", true, nil), maxMessageBytes)
	case StatusAbandoned:
		a.AbandonedAt = f.timestamp("abandonedAt", true)
	}
	if route == RouteComplete {
		// The row's facts are required on complete (C2, P12).
		a.Size = f.integer("size", true, 1, maxSafeInteger)
		a.SHA256 = f.pattern("sha256", true, sha256Pattern)
		a.AnnounceID = f.pattern("announceId", false, uuidPattern)
	}
	if f.err != nil {
		return bad(f.err.Error())
	}
	return a, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// AnnounceRequest is POST /v1/archives's body.
type AnnounceRequest struct {
	ArchiveID      string `json:"archiveId"`
	InstallationID string `json:"installationId"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	ContentMD5     string `json:"contentMd5"`
	AnnounceID     string `json:"announceId"`
}

// CompleteRequest is POST /v1/archives/{id}/complete's body.
type CompleteRequest struct {
	ArchiveID      string `json:"archiveId"`
	InstallationID string `json:"installationId"`
	VersionID      string `json:"versionId,omitempty"`
	AnnounceID     string `json:"announceId,omitempty"`
}

// Announce sends one announcement.
func (c *Control) Announce(ctx context.Context, credential string, r AnnounceRequest) (Answer, error) {
	if !uuidPattern.MatchString(r.ArchiveID) {
		return Answer{}, &Failure{Kind: KindRetry, Route: RouteAnnounce, Reason: "an invalid archive ID"}
	}
	a, err := c.do(ctx, RouteAnnounce, http.MethodPost, "/v1/archives", credential, r, MaxAnswerBytes)
	if err != nil {
		return Answer{}, err
	}
	ans, f := decodeAnswer(RouteAnnounce, a.status, a.header, a.body, c.now())
	if f != nil {
		return Answer{}, f
	}
	return ans, nil
}

// Complete asks the service to complete an archive, or (without a
// version ID and with an announceId) reconciles an unanswered
// announcement, fencing it.
func (c *Control) Complete(ctx context.Context, credential string, r CompleteRequest) (Answer, error) {
	if !uuidPattern.MatchString(r.ArchiveID) {
		return Answer{}, &Failure{Kind: KindRetry, Route: RouteComplete, Reason: "an invalid archive ID"}
	}
	a, err := c.do(ctx, RouteComplete, http.MethodPost, "/v1/archives/"+r.ArchiveID+"/complete", credential, r, MaxAnswerBytes)
	if err != nil {
		return Answer{}, err
	}
	ans, f := decodeAnswer(RouteComplete, a.status, a.header, a.body, c.now())
	if f != nil {
		return Answer{}, f
	}
	return ans, nil
}

// Report is the Delivery Report v1, built by an allowlist of fixed fields:
// nothing else can be sent.
type Report struct {
	ReportVersion        int              `json:"reportVersion"`
	ArchiveID            string           `json:"archiveId"`
	InstallationID       string           `json:"installationId"`
	CreatedAt            string           `json:"createdAt"`
	Release              string           `json:"release"`
	RequiredKeyVersions  []int            `json:"requiredKeyVersions"`
	LocalVerification    *ReportCheck     `json:"localVerification,omitempty"`
	RemoteVerification   *ReportCheck     `json:"remoteVerification,omitempty"`
	Capture              *ReportCapture   `json:"capture,omitempty"`
	InstallationDelivery *ReportDelivered `json:"installationDelivery,omitempty"`
}

// ReportCheck is a local or remote check.
type ReportCheck struct {
	Integrity     bool   `json:"integrity"`
	Compatibility bool   `json:"compatibility"`
	KeyMatch      bool   `json:"keyMatch"`
	TargetRelease string `json:"targetRelease"`
	CheckedAt     string `json:"checkedAt"`
}

// ReportCapture is how the capture ran.
type ReportCapture struct {
	Mode           string `json:"mode"`
	SnapshotHeldMs int64  `json:"snapshotHeldMs"`
	DumpMs         int64  `json:"dumpMs"`
	DumpBytes      int64  `json:"dumpBytes"`
}

// ReportDelivered is the host's own observation of its upload.
type ReportDelivered struct {
	UploadedAt string `json:"uploadedAt"`
	VersionID  string `json:"versionId"`
}

// SendReport sends a Delivery Report: 204 is the one success (P8).
func (c *Control) SendReport(ctx context.Context, credential string, r Report) error {
	if !uuidPattern.MatchString(r.ArchiveID) {
		return &Failure{Kind: KindRetry, Route: RouteReport, Reason: "an invalid archive ID"}
	}
	a, err := c.do(ctx, RouteReport, http.MethodPut, "/v1/archives/"+r.ArchiveID+"/report", credential, r, MaxAnswerBytes)
	if err != nil {
		return err
	}
	if a.status != http.StatusNoContent {
		return malformed(RouteReport, a.status, "an unexpected status")
	}
	return nil
}
