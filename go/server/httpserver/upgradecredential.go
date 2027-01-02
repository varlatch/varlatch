// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// The web upgrade's request on a hosted-only installation carries a read
// credential (ADR-0040). The route's own rules, beside the request service's
// (upgraderequests.RequestWith):
//
//   - its body is at most MaxUpgradeRequestBody, counted as it is read,
//     with or without Content-Length (a chunked body included): reading
//     stops one byte past it and the request is refused before anything
//     is decoded. The buffer is zeroed once the request is answered;
//   - readCredential.value is decoded by hand from that buffer into bytes
//     (takeCredentialValue), and the generated decoder gets the body
//     without it, so no Go string of it is made here; the bytes go to the
//     request service, which clears them, or are zeroed once the request
//     is answered. Best effort: what Go copies later, to use it, stays
//     until it is collected (upgraderequests);
//   - when the request carries a read credential, or the installation is
//     hosted-only (or that cannot be decided), the Origin header must be
//     the public URL's origin exactly, as /auth's sameOrigin checks it,
//     besides the dashboard session's bearer: a missing or different Origin
//     is 403. Another installation's request without one is as before;
//   - its body is never captured: the access log carries no body, and no
//     error message or log line quotes it.

// upgradeRequestPath is the route that files a web upgrade.
const upgradeRequestPath = "/v1/installation/upgrade-request"

// MaxUpgradeRequestBody is that route's body cap.
const MaxUpgradeRequestBody = 8 << 10

// bodyReceivedKey carries when the route's body began to be read: the
// read credential's ceiling counts from it.
type bodyReceivedKey struct{}

// capUpgradeRequest reads the route's body up to its cap, refusing (and
// answering) one byte more: the body, and when its reading began.
func capUpgradeRequest(w http.ResponseWriter, r *http.Request) ([]byte, time.Time, bool) {
	received := time.Now()
	tooLarge := func() ([]byte, time.Time, bool) {
		writeError(w, r, http.StatusRequestEntityTooLarge, "VALIDATION_FAILED", "Request body exceeds 8 KiB")
		return nil, received, false
	}
	if r.ContentLength > MaxUpgradeRequestBody {
		return tooLarge()
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, received, true
	}
	var buf bytes.Buffer
	buf.Grow(MaxUpgradeRequestBody + 1)
	_, err := io.Copy(&buf, io.LimitReader(r.Body, MaxUpgradeRequestBody+1))
	_ = r.Body.Close()
	body := buf.Bytes()
	if err != nil {
		clear(body)
		writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Request body could not be read")
		return nil, received, false
	}
	if len(body) > MaxUpgradeRequestBody {
		clear(body)
		return tooLarge()
	}
	return body, received, true
}

// upgradeOrigin is the route's Origin check: the public URL's origin
// exactly.
func (o *operations) upgradeOrigin(ctx context.Context) error {
	r := httpRequestOf(ctx)
	rp := o.s.opts.Auth.RP()
	if r == nil || rp == nil || headerValue(r, "Origin") == "" || headerValue(r, "Origin") != rp.Origin {
		return &domainerr.Error{Code: "PERMISSION_DENIED", Message: "Cross-site request refused: it does not come from this installation's origin",
			Details: jsvalue.Object{{Key: "reason", Value: "origin"}}}
	}
	return nil
}

// credentialValueKey carries the request's credentialValue.
type credentialValueKey struct{}

// credentialValue is readCredential.value's bytes, decoded by hand from
// the capped body; nil when there was none. Whoever takes them (take)
// clears them; ServeHTTP clears what is left once the request is
// answered.
type credentialValue struct {
	b []byte
}

// take hands the bytes over: the caller owns them from then on.
func (c *credentialValue) take() []byte {
	if c == nil {
		return nil
	}
	b := c.b
	c.b = nil
	return b
}

func (c *credentialValue) clear() {
	if c != nil {
		clear(c.b)
		c.b = nil
	}
}

// heldValue is the request's credential value, nil without one.
func heldValue(ctx context.Context) *credentialValue {
	if r := httpRequestOf(ctx); r != nil {
		v, _ := r.Context().Value(credentialValueKey{}).(*credentialValue)
		return v
	}
	return nil
}

// takeCredentialValue takes readCredential.value out of body: its bytes,
// decoded by hand, and the body without the member, for the generated
// decoder. A body that is not a JSON object, or whose readCredential is
// not an object or has no value, or a value that is not a string, is
// returned as it is (value nil): the decoder refuses what is wrong in it.
// The copies made on the way that hold the value are zeroed.
//
// encoding/json, which the generated decoder uses, matches member names
// case-insensitively; this decoder matches them exactly. A body with a
// member that only differs in case from readCredential, or from value in
// readCredential, would take the value past it as a Go string: refused is
// true for it (value nil), and the request is answered 400 unread.
func takeCredentialValue(body []byte) (stripped, value []byte, refused bool) {
	if !json.Valid(body) {
		return body, nil, false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body, nil, false
	}
	if caseVariant(top, "readCredential") {
		clearRaw(top)
		return body, nil, true
	}
	rc, ok := top["readCredential"]
	if !ok {
		return body, nil, false
	}
	defer clear(rc)
	var inner map[string]json.RawMessage
	if json.Unmarshal(rc, &inner) != nil {
		return body, nil, false
	}
	if caseVariant(inner, "value") {
		clearRaw(inner)
		return body, nil, true
	}
	raw, ok := inner["value"]
	if !ok {
		return body, nil, false
	}
	defer clear(raw)
	value, ok = unquoteJSON(raw)
	if !ok {
		return body, nil, false
	}
	delete(inner, "value")
	stripped1, err := json.Marshal(inner)
	if err != nil {
		clear(value)
		return body, nil, false
	}
	top["readCredential"] = stripped1
	stripped, err = json.Marshal(top)
	if err != nil {
		clear(value)
		return body, nil, false
	}
	return stripped, value, false
}

// caseVariant is whether m has a member whose name matches name the way
// encoding/json matches it (case-insensitively) but is not name itself.
func caseVariant(m map[string]json.RawMessage, name string) bool {
	for k := range m {
		if k != name && strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// clearRaw zeroes the members' raw bytes (a value may be among them).
func clearRaw(m map[string]json.RawMessage) {
	for _, v := range m {
		clear(v)
	}
}

// unquoteJSON decodes a JSON string literal into new bytes, never through
// a Go string: ok false for anything but one valid string literal (the
// partial bytes are zeroed).
func unquoteJSON(q []byte) ([]byte, bool) {
	if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
		return nil, false
	}
	s := q[1 : len(q)-1]
	out := make([]byte, 0, len(s))
	fail := func() ([]byte, bool) {
		clear(out[:cap(out)])
		return nil, false
	}
	hex4 := func(b []byte) (rune, bool) {
		if len(b) < 4 {
			return 0, false
		}
		var r rune
		for _, c := range b[:4] {
			r <<= 4
			switch {
			case c >= '0' && c <= '9':
				r |= rune(c - '0')
			case c >= 'a' && c <= 'f':
				r |= rune(c-'a') + 10
			case c >= 'A' && c <= 'F':
				r |= rune(c-'A') + 10
			default:
				return 0, false
			}
		}
		return r, true
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"' || c < 0x20:
			return fail()
		case c != '\\':
			out = append(out, c)
			i++
			continue
		}
		if i+1 >= len(s) {
			return fail()
		}
		switch e := s[i+1]; e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(s[i+2:])
			if !ok {
				return fail()
			}
			i += 6
			if utf16.IsSurrogate(r) {
				r2 := rune(-1)
				if i+1 < len(s) && s[i] == '\\' && s[i+1] == 'u' {
					if v, ok := hex4(s[i+2:]); ok {
						r2 = v
					}
				}
				if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
					r = d
					i += 6
				} else {
					r = utf8.RuneError
				}
			}
			out = utf8.AppendRune(out, r)
			continue
		default:
			return fail()
		}
		i += 2
	}
	return out, true
}

// suppliedOf is the body's read credential, as the request service takes
// it; nil when there is none. Its bytes are the ones ServeHTTP decoded by
// hand (takeCredentialValue), handed over here.
func suppliedOf(ctx context.Context, body *api.RequestInstallationUpgradeJSONRequestBody) *upgraderequests.Supplied {
	if body == nil || body.ReadCredential == nil {
		return nil
	}
	c := &upgraderequests.Supplied{Kind: string(body.ReadCredential.Kind), Received: time.Now(), Secret: heldValue(ctx).take()}
	if r := httpRequestOf(ctx); r != nil {
		if at, ok := r.Context().Value(bodyReceivedKey{}).(time.Time); ok {
			c.Received = at
		}
	}
	return c
}

// credentialSent is whether the request carries a read credential.
func credentialSent(ctx context.Context, body *api.RequestInstallationUpgradeJSONRequestBody) bool {
	if body != nil && body.ReadCredential != nil {
		return true
	}
	v := heldValue(ctx)
	return v != nil && v.b != nil
}

// testHooks are the tests' views into a request (nil otherwise).
var testHooks struct {
	// credentialHeld sees the request's held credential value as ServeHTTP
	// keeps it, before the operation runs.
	credentialHeld func(*credentialValue)
}
