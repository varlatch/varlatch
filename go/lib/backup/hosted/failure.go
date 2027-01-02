// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Code is one of protocol v1's error codes (E1).
type Code string

// The closed list: v1's codes, ANNOUNCE_FENCED among them.
const (
	AuthenticationRequired Code = "AUTHENTICATION_REQUIRED"
	InvalidCredential      Code = "INVALID_CREDENTIAL"
	CredentialRevoked      Code = "CREDENTIAL_REVOKED"
	PairingInvalid         Code = "PAIRING_INVALID"
	PairingSuperseded      Code = "PAIRING_SUPERSEDED"
	PairingStaleAttempt    Code = "PAIRING_STALE_ATTEMPT"
	NotEntitled            Code = "NOT_ENTITLED"
	ValidationFailed       Code = "VALIDATION_FAILED"
	SizeOutOfRange         Code = "SIZE_OUT_OF_RANGE"
	ArchiveConflict        Code = "ARCHIVE_CONFLICT"
	AnnounceFenced         Code = "ANNOUNCE_FENCED"
	ArchiveUnknown         Code = "ARCHIVE_UNKNOWN"
	RateLimited            Code = "RATE_LIMITED"
	Maintenance            Code = "MAINTENANCE"
	Internal               Code = "INTERNAL"
)

// Route is one endpoint of protocol v1, as E1 names them.
type Route string

// The routes.
const (
	RouteMeta     Route = "meta"
	RouteRedeem   Route = "redemption"
	RouteAnnounce Route = "announce"
	RouteComplete Route = "complete"
	RouteReport   Route = "report"
	RouteListing  Route = "listing"
	RouteDownload Route = "download"
)

var (
	allRoutes     = []Route{RouteMeta, RouteRedeem, RouteAnnounce, RouteComplete, RouteReport, RouteListing, RouteDownload}
	authenticated = []Route{RouteAnnounce, RouteComplete, RouteReport, RouteListing, RouteDownload}
)

// e1 is each code's status and the routes it is listed for.
var e1 = map[Code]struct {
	status int
	routes []Route
}{
	AuthenticationRequired: {401, authenticated},
	InvalidCredential:      {401, authenticated},
	CredentialRevoked:      {401, authenticated},
	PairingInvalid:         {400, []Route{RouteRedeem}},
	PairingSuperseded:      {409, []Route{RouteRedeem}},
	PairingStaleAttempt:    {409, []Route{RouteRedeem}},
	NotEntitled:            {403, []Route{RouteAnnounce, RouteRedeem}},
	ValidationFailed:       {400, allRoutes},
	SizeOutOfRange:         {413, []Route{RouteAnnounce}},
	ArchiveConflict:        {409, []Route{RouteAnnounce}},
	AnnounceFenced:         {409, []Route{RouteAnnounce}},
	ArchiveUnknown:         {404, []Route{RouteComplete, RouteReport, RouteDownload}},
	RateLimited:            {429, []Route{RouteAnnounce, RouteComplete}},
	Maintenance:            {503, allRoutes},
	Internal:               {500, allRoutes},
}

// Kind is how a failed answer is taken.
type Kind int

const (
	// KindError is an answer acted on as its code (E1).
	KindError Kind = iota + 1
	// KindMalformed is an answer that breaks the contract: recorded, retried
	// with the backoff, never acted on.
	KindMalformed
	// KindRetry is a failure to retry like a network error: no answer, a
	// proxy's page, a redirect, an unknown code (C8, C10).
	KindRetry
	// KindUnsupported is a service that speaks another protocol (P1).
	KindUnsupported
)

// maxWaitSeconds caps any wait the service asks for.
const maxWaitSeconds = 86400

// Failure is a request that did not succeed. Its text names the step and
// what went wrong only: never a URL, a credential or the service's text
// (Message and Details are display values, D1, for the operator).
type Failure struct {
	Kind  Kind
	Route Route
	// Code is the error code, for KindError.
	Code Code
	// Status is the HTTP status, 0 when there was no answer.
	Status int
	// Reason is the closed reason of a KindRetry or KindMalformed failure.
	Reason string
	// Wait is how long the service asked to be left alone (Retry-After,
	// retryAfterSeconds), capped at a day; 0 when it did not ask.
	Wait time.Duration
	// Message, RequestID and Field are the envelope's display values,
	// sanitized (D1); empty when absent or invalid (C11).
	Message   string
	RequestID string
	Field     string
	// Cutoff is NOT_ENTITLED's details.cutoff, sanitized.
	Cutoff string
	// DetailReason is NOT_ENTITLED's details.reason, when it is one of the
	// closed values.
	DetailReason string
}

// detailReasons are NOT_ENTITLED's details.reason's closed values.
var detailReasons = []string{"not_entitled", "server_limit", "capacity", "trial_used", "storage_quota"}

func (f *Failure) Error() string {
	switch f.Kind {
	case KindError:
		// The code and a fixed sentence: never the service's own text,
		// which could carry anything (Message is for a debug view only).
		s := fmt.Sprintf("the hosted backup service answered %s (%s)", f.Code, f.Route)
		if m := codeMeaning[f.Code]; m != "" {
			s += ": " + m
		}
		return s
	case KindMalformed:
		return fmt.Sprintf("the hosted backup service's answer (%s) is malformed: %s", f.Route, f.Reason)
	case KindUnsupported:
		return "the hosted backup service speaks a protocol this release does not support"
	}
	if f.Status != 0 {
		return fmt.Sprintf("the hosted backup service's request (%s) failed: HTTP %d%s", f.Route, f.Status, reasonSuffix(f.Reason))
	}
	return fmt.Sprintf("the hosted backup service's request (%s) failed%s", f.Route, reasonSuffix(f.Reason))
}

func reasonSuffix(r string) string {
	if r == "" {
		return ""
	}
	return ": " + r
}

// codeMeaning is each code's fixed sentence.
var codeMeaning = map[Code]string{
	AuthenticationRequired: "the request carried no credential",
	InvalidCredential:      "the credential is not known",
	CredentialRevoked:      "the credential was revoked",
	PairingInvalid:         "the Pairing Code is wrong, expired or used",
	PairingSuperseded:      "this installation was paired again since",
	PairingStaleAttempt:    "a newer attempt of this pairing was processed",
	NotEntitled:            "the account has no active plan for this",
	ValidationFailed:       "the service refused the request's form",
	SizeOutOfRange:         "the archive's size is outside the plan's range",
	ArchiveConflict:        "the slot holds other bytes under this archive ID",
	AnnounceFenced:         "the announcement was fenced by a reconciliation",
	ArchiveUnknown:         "the service has no such archive",
	RateLimited:            "the service asks to wait",
	Maintenance:            "the service is in maintenance",
	Internal:               "the service had an internal error",
}

// Is reports whether err is a Failure acted on as code.
func Is(err error, code Code) bool {
	f, ok := err.(*Failure)
	return ok && f.Kind == KindError && f.Code == code
}

func malformed(route Route, status int, reason string) *Failure {
	return &Failure{Kind: KindMalformed, Route: route, Status: status, Reason: reason}
}

// classify takes a non-2xx answer (E1, C10, C11). body is what was read
// within the route's limit.
func classify(route Route, status int, header http.Header, body []byte, now time.Time) *Failure {
	wait := retryAfter(header.Values("Retry-After"), now)
	if status >= 300 && status < 400 {
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "a redirect, not followed"}
	}
	env := envelopeOf(body)
	if status == http.StatusTooManyRequests {
		// A 429 is RATE_LIMITED unless a valid envelope names another known
		// code (C10).
		if env.valid && env.known && env.code != RateLimited {
			return malformed(route, status, "a 429 that names another code")
		}
		f := &Failure{Kind: KindError, Route: route, Code: RateLimited, Status: status, Wait: wait}
		env.fill(f)
		return f
	}
	if !env.valid {
		// Any other status without the envelope: a failure to retry, never
		// revocation, even for 401 or 403 (C10).
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "an answer without the error envelope", Wait: wait}
	}
	if !env.known {
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "an error code this release does not know", Wait: wait}
	}
	rule := e1[env.code]
	if rule.status != status {
		return malformed(route, status, fmt.Sprintf("%s with HTTP %d", env.code, status))
	}
	if !slices.Contains(rule.routes, route) {
		return malformed(route, status, fmt.Sprintf("%s on a route it is not listed for", env.code))
	}
	f := &Failure{Kind: KindError, Route: route, Code: env.code, Status: status, Wait: wait}
	env.fill(f)
	return f
}

// envelope is the error envelope as far as it could be read.
type envelope struct {
	valid, known bool
	code         Code
	message      string
	requestID    string
	field        string
	cutoff       string
	reason       string
	// wait is the envelope's retryAfterSeconds, capped.
	wait time.Duration
}

func (e envelope) fill(f *Failure) {
	f.Message, f.RequestID, f.Field, f.Cutoff = e.message, e.requestID, e.field, e.cutoff
	if f.Code == NotEntitled && slices.Contains(detailReasons, e.reason) {
		f.DetailReason = e.reason
	}
	// Retry-After and retryAfterSeconds both given: the larger, each
	// capped first (C10).
	f.Wait = max(f.Wait, e.wait)
}

// maxMessageBytes is how much of a display value is shown (P6).
const maxMessageBytes = 1000

// envelopeOf reads {"error":{"code":..., "message", "requestId",
// "details"}}. valid when it parses with no name twice and code is a
// string; known when that string is one of E1's codes. The other members
// are display only, dropped when invalid (C11).
func envelopeOf(body []byte) envelope {
	var e envelope
	n, err := parseAnswer(body)
	if err != nil {
		return e
	}
	inner, ok := n.get("error")
	if !ok || inner.kind != kindObject {
		return e
	}
	code, ok := inner.get("code")
	if !ok || code.kind != kindString {
		return e
	}
	e.valid = true
	e.code = Code(code.text)
	_, e.known = e1[e.code]
	if w, ok := inner.get("retryAfterSeconds"); ok && w.kind == kindNumber {
		if secs, valid := waitOf(w.text); valid {
			e.wait = time.Duration(secs) * time.Second
		}
	}
	if m, ok := inner.get("message"); ok && m.kind == kindString {
		e.message = Display(m.text, maxMessageBytes)
	}
	if r, ok := inner.get("requestId"); ok && r.kind == kindString {
		e.requestID = Display(r.text, 100)
	}
	if d, ok := inner.get("details"); ok && d.kind == kindObject {
		if fl, ok := d.get("field"); ok && fl.kind == kindString && fieldName.MatchString(fl.text) {
			e.field = fl.text
		}
		if r, ok := d.get("reason"); ok && r.kind == kindString {
			e.reason = r.text
		}
		if c, ok := d.get("cutoff"); ok && c.kind == kindString {
			if _, valid := ParseTimestamp(c.text); valid {
				e.cutoff = c.text
			}
		}
	}
	return e
}

// fieldName is a details.field that is shown: a member name.
var fieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,63}$`)

var retryAfterSeconds = regexp.MustCompile(`^[0-9]+$`)

// retryAfter reads Retry-After (C10): seconds, capped at a day; an HTTP
// date, as the seconds until it by the host's clock (0 when past); any
// other form, or the header given twice, is ignored (the backoff applies).
func retryAfter(values []string, now time.Time) time.Duration {
	if len(values) != 1 {
		return 0
	}
	v := strings.TrimSpace(values[0])
	if retryAfterSeconds.MatchString(v) {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > maxWaitSeconds {
			n = maxWaitSeconds
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0
		}
		return min(d, maxWaitSeconds*time.Second)
	}
	return 0
}

// Display is a value the service sent for a person to read (D1): control
// characters, bidirectional overrides and isolates and other format
// characters (which is how terminal escapes start) replaced by U+FFFD, and
// at most max bytes kept, on a character boundary. No display value ever
// selects an action.
func Display(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			r = '\uFFFD'
		}
		if b.Len()+len(string(r)) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
