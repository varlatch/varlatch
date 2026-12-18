// SPDX-License-Identifier: Apache-2.0

// Package watch is the watch protocol's client side (ADR-0072 Decision 1):
// the offline watcher's routes under /watch/v1, their messages, a strict
// decoder of the watcher's answers, and the classification of its errors.
// It sends nothing by itself: the caller hands it the HTTP client, a
// transport made for the watcher (go/server/outbound's watcher purpose).
//
// It decodes as protocol v1 decodes (lib/backup/hosted): unknown members,
// duplicate names, null for a member and non-integer numbers are refused;
// an answer is at most MaxAnswerBytes. It shares no secret with protocol
// v1: a Watcher Pairing Code is vlwp_, a Watcher Credential vlwh_.
package watch

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Code is one of the watch protocol's error codes (WE1).
type Code string

// The codes the watch routes answer with, and protocol v1's codes the
// watch routes never use (known, so an answer naming one is malformed,
// not an unknown code).
const (
	AuthenticationRequired Code = "AUTHENTICATION_REQUIRED"
	InvalidCredential      Code = "INVALID_CREDENTIAL"
	CredentialRevoked      Code = "CREDENTIAL_REVOKED"
	RepairNeeded           Code = "REPAIR_NEEDED"
	PairingInvalid         Code = "PAIRING_INVALID"
	PairingSuperseded      Code = "PAIRING_SUPERSEDED"
	PairingStaleAttempt    Code = "PAIRING_STALE_ATTEMPT"
	NotEntitled            Code = "NOT_ENTITLED"
	ValidationFailed       Code = "VALIDATION_FAILED"
	InstallationMismatch   Code = "INSTALLATION_MISMATCH"
	RateLimited            Code = "RATE_LIMITED"
	Maintenance            Code = "MAINTENANCE"
	Internal               Code = "INTERNAL"

	sizeOutOfRange  Code = "SIZE_OUT_OF_RANGE"
	archiveConflict Code = "ARCHIVE_CONFLICT"
	announceFenced  Code = "ANNOUNCE_FENCED"
	archiveUnknown  Code = "ARCHIVE_UNKNOWN"
)

// Route is one watch route, as WE1 names them.
type Route string

// The routes.
const (
	RouteMeta   Route = "watch-meta"
	RouteRedeem Route = "watch-redemption"
	RouteBeat   Route = "watch-beat"
)

var allRoutes = []Route{RouteMeta, RouteRedeem, RouteBeat}

type rule struct {
	status int
	routes []Route
}

// we1 is each code's status and the routes it is listed for (the
// service's protocol.WatchE1).
var we1 = map[Code]rule{
	AuthenticationRequired: {401, []Route{RouteBeat}},
	InvalidCredential:      {401, []Route{RouteBeat}},
	CredentialRevoked:      {401, []Route{RouteBeat}},
	RepairNeeded:           {401, []Route{RouteBeat}},
	PairingInvalid:         {400, []Route{RouteRedeem}},
	PairingSuperseded:      {409, []Route{RouteRedeem}},
	PairingStaleAttempt:    {409, []Route{RouteRedeem}},
	NotEntitled:            {403, []Route{RouteRedeem}},
	ValidationFailed:       {400, allRoutes},
	InstallationMismatch:   {409, []Route{RouteBeat}},
	RateLimited:            {429, []Route{RouteRedeem, RouteBeat}},
	Maintenance:            {503, allRoutes},
	Internal:               {500, allRoutes},
	// Protocol v1's own codes: listed on no watch route.
	sizeOutOfRange:  {413, nil},
	archiveConflict: {409, nil},
	announceFenced:  {409, nil},
	archiveUnknown:  {404, nil},
}

// Kind is how a failed request is taken.
type Kind int

const (
	// KindError is an answer acted on as its code.
	KindError Kind = iota + 1
	// KindMalformed is an answer that breaks the contract: never acted on,
	// retried as a failure.
	KindMalformed
	// KindRetry is a failure to retry: no answer, a proxy's page, a
	// redirect, an unknown code.
	KindRetry
	// KindUnsupported is a service that speaks another protocol.
	KindUnsupported
)

// maxWaitSeconds caps any wait the service asks for.
const maxWaitSeconds = 86400

// Failure is a request that did not succeed. Its text names the route and
// what went wrong only: never a URL, a credential or the service's text.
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
	// DetailReason is NOT_ENTITLED's or PAIRING_INVALID's details.reason,
	// when it is one of the closed values.
	DetailReason string
}

func (f *Failure) Error() string {
	switch f.Kind {
	case KindError:
		s := fmt.Sprintf("the watcher service answered %s (%s)", f.Code, f.Route)
		if m := codeMeaning[f.Code]; m != "" {
			s += ": " + m
		}
		if f.DetailReason != "" {
			s += " (" + f.DetailReason + ")"
		}
		return s
	case KindMalformed:
		return fmt.Sprintf("the watcher service's answer (%s) is malformed: %s", f.Route, f.Reason)
	case KindUnsupported:
		return "the watcher service speaks a protocol this release does not support"
	}
	if f.Status != 0 {
		return fmt.Sprintf("the watcher service's request (%s) failed: HTTP %d%s", f.Route, f.Status, reasonSuffix(f.Reason))
	}
	return fmt.Sprintf("the watcher service's request (%s) failed%s", f.Route, reasonSuffix(f.Reason))
}

func reasonSuffix(r string) string {
	if r == "" {
		return ""
	}
	return ": " + r
}

var codeMeaning = map[Code]string{
	AuthenticationRequired: "the request carried no Watcher Credential",
	InvalidCredential:      "the Watcher Credential is not known",
	CredentialRevoked:      "the Watcher Credential was revoked",
	RepairNeeded:           "the service was restored and does not know this Watcher Credential",
	PairingInvalid:         "the Watcher Pairing Code is wrong, expired or used",
	PairingSuperseded:      "this server was paired again since",
	PairingStaleAttempt:    "a newer attempt of this pairing was processed",
	NotEntitled:            "the account cannot watch this server now",
	ValidationFailed:       "the service refused the request's form",
	InstallationMismatch:   "the Watcher Credential belongs to another installation",
	RateLimited:            "the service asks to wait",
	Maintenance:            "the service is in maintenance",
	Internal:               "the service had an internal error",
}

// Is reports whether err is a Failure acted on as code.
func Is(err error, code Code) bool {
	f, ok := err.(*Failure)
	return ok && f.Kind == KindError && f.Code == code
}

// PairAgain reports whether err means the host must pair again: the
// credential is unknown (INVALID_CREDENTIAL, REPAIR_NEEDED) or revoked
// (ADR-0072 Decision 7).
func PairAgain(err error) bool {
	return Is(err, InvalidCredential) || Is(err, RepairNeeded) || Is(err, CredentialRevoked)
}

func malformed(route Route, status int, reason string) *Failure {
	return &Failure{Kind: KindMalformed, Route: route, Status: status, Reason: reason}
}

// detailReasons are details.reason's closed values per code.
var detailReasons = map[Code][]string{
	NotEntitled:    {"not_entitled", "watcher_disabled", "no_verified_contact", "server_limit", "capacity", "trial_used"},
	PairingInvalid: {"needs_bound_code"},
}

// Classify takes a non-2xx answer on route. body is what was read within
// MaxAnswerBytes.
func Classify(route Route, status int, header http.Header, body []byte, now time.Time) *Failure {
	wait := retryAfter(header.Values("Retry-After"), now)
	if status >= 300 && status < 400 {
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "a redirect, not followed"}
	}
	env := envelopeOf(body)
	// A malformed answer's code and body wait are not acted on; a valid
	// Retry-After header still is.
	bad := func(reason string) *Failure {
		f := malformed(route, status, reason)
		f.Wait = wait
		return f
	}
	if status == http.StatusTooManyRequests {
		// A 429 is RATE_LIMITED unless the watch envelope names another
		// known code: a bare 429 or a proxy's page is RATE_LIMITED too, its
		// wait only Retry-After's (WE1).
		if env.strict && env.known && env.code != RateLimited {
			return bad("a 429 that names another code")
		}
		if env.strict {
			wait = max(wait, env.wait)
		}
		return &Failure{Kind: KindError, Route: route, Code: RateLimited, Status: status, Wait: wait}
	}
	if !env.valid {
		// Without the envelope: a failure to retry, never a refusal, even
		// for 401 or 403.
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "an answer without the error envelope", Wait: wait}
	}
	if !env.known {
		return &Failure{Kind: KindRetry, Route: route, Status: status, Reason: "an error code this release does not know", Wait: wait}
	}
	if !env.strict {
		// A known code is acted on only in the watch contract's envelope:
		// never a refusal (a "pair again") read from anything looser.
		return bad("the error envelope is not the watch contract's")
	}
	r := we1[env.code]
	if r.status != status {
		return bad(fmt.Sprintf("%s with HTTP %d", env.code, status))
	}
	if !slices.Contains(r.routes, route) {
		return bad(fmt.Sprintf("%s on a route it is not listed for", env.code))
	}
	f := &Failure{Kind: KindError, Route: route, Code: env.code, Status: status, Wait: max(wait, env.wait)}
	if slices.Contains(detailReasons[env.code], env.reason) {
		f.DetailReason = env.reason
	}
	return f
}

// envelope is the error envelope as far as it could be read: valid when
// it parses as one object with no name twice and error.code is a string;
// known when that string is a code of the table; strict when it is the
// watch contract's envelope exactly (strictError). The other members are
// display only and never selected on, but details.reason's closed values.
type envelope struct {
	valid, known, strict bool
	code                 Code
	reason               string
	wait                 time.Duration
}

func envelopeOf(body []byte) envelope {
	var e envelope
	top, err := parseObject(body)
	if err != nil {
		return e
	}
	inner, ok := top["error"]
	if !ok || inner.kind != kindObject {
		return e
	}
	code, ok := inner.obj["code"]
	if !ok || code.kind != kindString {
		return e
	}
	e.valid = true
	e.code = Code(code.str)
	_, e.known = we1[e.code]
	e.strict = len(top) == 1 && strictError(inner.obj, &e)
	return e
}

// strictError reads the envelope's error object as the watch contract
// writes it (the service's envelope): code, message and requestId, each a
// string; details, when present, an object whose reason is read when it
// is a string; retryAfterSeconds, when present, a whole number of
// seconds. Any other member, or another form, is not the contract's.
func strictError(m map[string]*value, e *envelope) bool {
	for name, v := range m {
		switch name {
		case "code", "message", "requestId":
			if v.kind != kindString {
				return false
			}
		case "details":
			if v.kind != kindObject {
				return false
			}
			if r, ok := v.obj["reason"]; ok {
				if r.kind != kindString {
					return false
				}
				e.reason = r.str
			}
		case "retryAfterSeconds":
			n, ok := wholeSeconds(v)
			if !ok {
				return false
			}
			e.wait = time.Duration(min(n, maxWaitSeconds)) * time.Second
		default:
			return false
		}
	}
	_, message := m["message"]
	_, request := m["requestId"]
	return message && request
}

// wholeSeconds is v as a whole number from 0 to MaxSafeInteger, written
// as one (no fraction, no exponent, no sign, no leading zero).
func wholeSeconds(v *value) (int64, bool) {
	if v.kind != kindNumber || v.str == "" || len(v.str) > 16 || strings.Trim(v.str, "0123456789") != "" || len(v.str) > 1 && v.str[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseInt(v.str, 10, 64)
	if err != nil || n > MaxSafeInteger {
		return 0, false
	}
	return n, true
}

// retryAfter reads Retry-After: seconds, capped at a day; an HTTP date,
// as the seconds until it by the host's clock (0 when past); any other
// form, or the header given twice, is ignored.
func retryAfter(values []string, now time.Time) time.Duration {
	if len(values) != 1 {
		return 0
	}
	v := strings.TrimSpace(values[0])
	if v != "" && strings.Trim(v, "0123456789") == "" {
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

// Display is a value the service sent for a person to read: control and
// format characters replaced by U+FFFD, at most max bytes kept, on a
// character boundary.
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
