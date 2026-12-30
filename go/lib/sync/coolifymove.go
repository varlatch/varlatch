// SPDX-License-Identifier: Apache-2.0

package sync

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/whatwg"
)

// The Coolify move reader: what moving an existing Coolify application into
// Varlatch reads of it, and nothing else. It sends only GET requests (the
// version, the application, its variables), keeps both of the variables'
// scopes (production and preview deployments), and tells apart every state
// a value can be in. Unlike ReadRemote it never folds two rows with the
// same key into one, never reads a stored null as "", and refuses an
// answer it cannot read exactly instead of guessing.

// MoveRowState is what Coolify gave for one variable's value.
type MoveRowState string

const (
	// MoveValue is a non-empty string value.
	MoveValue MoveRowState = "value"
	// MoveEmpty is the empty string.
	MoveEmpty MoveRowState = "empty"
	// MoveNull is a stored null (a legacy Compose row, say).
	MoveNull MoveRowState = "null"
	// MoveWithheld is a row without a value that is not locked: Coolify
	// withholds values from a token without its read:sensitive permission
	// (or a team admin's or owner's).
	MoveWithheld MoveRowState = "withheld"
	// MoveLocked is a row without a value that is shown once: Coolify
	// never returns its value again.
	MoveLocked MoveRowState = "locked"
)

// MoveRow is one variable as Coolify returned it. A flag Coolify did not
// send is nil.
type MoveRow struct {
	UUID, Key string
	Preview   bool
	State     MoveRowState
	// Value is the value for MoveValue, "" otherwise.
	Value string
	// The flags, nil when absent.
	Literal, Multiline, BuildTime, Runtime, ShownOnce *bool
	// Comment is the row's comment, nil when absent or null.
	Comment *string

	raw Object
}

// StoredOtherwise is whether the row is stored in another form than the
// Coolify adapter writes a value of an application (storedOtherwise),
// expands saying whether the name is one Coolify resolves
// (platformExpands). It is the adapter's own rule, so a row adopted only
// when this is false is one a Target never rewrites for its form.
func (r MoveRow) StoredOtherwise(expands bool) bool {
	return storedOtherwise(r.raw, false, expands)
}

// MoveRead is what one read of an application gave.
type MoveRead struct {
	// Version is what Coolify's /version answered, trimmed of quotes.
	Version string
	// Name is what Coolify calls the application, "" when it was not read
	// or has none: platform text, for display only.
	Name string
	// Rows are the application's variables in Coolify's order, both scopes.
	Rows []MoveRow
}

// MoveReadReason is why a move read stopped.
type MoveReadReason string

const (
	MoveUnreachable        MoveReadReason = "unreachable"
	MoveTokenRejected      MoveReadReason = "token-rejected"
	MoveAbilityDenied      MoveReadReason = "ability-denied"
	MoveScopeDenied        MoveReadReason = "scope-denied"
	MoveResourceDenied     MoveReadReason = "resource-policy-denied"
	MoveAPIDisabled        MoveReadReason = "api-disabled"
	MoveAddressNotAllowed  MoveReadReason = "address-not-allowed"
	MoveForbidden          MoveReadReason = "forbidden"
	MoveNotFound           MoveReadReason = "not-found"
	MoveUnexpectedStatus   MoveReadReason = "unexpected-status"
	MoveNotCoolify         MoveReadReason = "not-coolify"
	MoveUnsupportedVersion MoveReadReason = "unsupported-version"
	MoveWrongApplication   MoveReadReason = "wrong-application"
	MoveMalformed          MoveReadReason = "malformed"
	MoveAmbiguousKey       MoveReadReason = "ambiguous-key"
)

// MoveReadError is a move read that stopped: which request, why, and the
// HTTP status when there was one. It carries no text from Coolify.
type MoveReadError struct {
	Step       string // "version", "application" or "envs"
	Reason     MoveReadReason
	HTTPStatus int
	// Key is the duplicated production key, for MoveAmbiguousKey.
	Key string
	// Cause is the transport error, for MoveUnreachable; never shown.
	Cause error
}

func (e *MoveReadError) Error() string {
	return "Coolify move read (" + e.Step + "): " + string(e.Reason)
}

func (e *MoveReadError) Unwrap() error { return e.Cause }

// MoveRetryDelay is how long a move read waits before its one retry of a
// request that failed on the network or with a 5xx. A variable for tests.
var MoveRetryDelay = time.Second

// coolifyMoveVersion is the Coolify versions the move reader supports:
// 4.7.x.
var coolifyMoveVersion = regexp.MustCompile(`^4\.7(\.[0-9]+)?([-+][A-Za-z0-9_.+-]*)?$`)

// moveVersionNumbers is the numeric part of a supported version, and a
// beta number when its suffix starts with one.
var moveVersionNumbers = regexp.MustCompile(`^([0-9]+\.[0-9]+(?:\.[0-9]+)?)(-beta\.[0-9]+)?`)

// MoveVersionLabel is a version the move reader accepted as answers,
// audit events and logs show it: major.minor[.patch], and "-beta.N" when
// Coolify named one; never the rest of what Coolify answered, which a move
// keeps only to compare.
func MoveVersionLabel(version string) string {
	m := moveVersionNumbers.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

// moveFlags are the row flags the reader checks the type of.
var moveFlags = []string{"is_literal", "is_multiline", "is_buildtime", "is_runtime", "is_shown_once", "is_preview"}

// ReadCoolifyMove reads req's application for a move: GET /version, then,
// when application is set, GET /applications/{uuid}, then GET
// /applications/{uuid}/envs. Each GET is retried once, after
// MoveRetryDelay, on a network error or a 5xx answer, never on a 4xx; the
// retry is skipped when ctx has ended. Any other request is never sent.
// req.BeforeRead is checked before each request and each retry.
func ReadCoolifyMove(ctx context.Context, req *Request, application bool) (MoveRead, error) {
	r := resourceOf(req.Destination)
	if r.kind != "application" || !coolifyUUIDPattern.MatchString(r.uuid) {
		return MoveRead{}, &AdapterError{Message: "A move reads one Coolify application"}
	}
	var out MoveRead
	version, err := moveGet(ctx, req, "version", "/version")
	if err != nil {
		return MoveRead{}, err
	}
	text := whatwg.Trim(version.text())
	if !coolifyVersionText.MatchString(text) {
		return MoveRead{}, &MoveReadError{Step: "version", Reason: MoveNotCoolify, HTTPStatus: version.status}
	}
	out.Version = strings.TrimPrefix(strings.Trim(text, `"`), "v")
	if !coolifyMoveVersion.MatchString(out.Version) {
		return MoveRead{}, &MoveReadError{Step: "version", Reason: MoveUnsupportedVersion, HTTPStatus: version.status}
	}
	if application {
		app, err := moveGet(ctx, req, "application", r.path)
		if err != nil {
			return MoveRead{}, err
		}
		body, isJSON := app.jsonBody()
		o, isObject := body.(Object)
		if !isJSON || !isObject || o.Value("uuid") != r.uuid {
			return MoveRead{}, &MoveReadError{Step: "application", Reason: MoveWrongApplication, HTTPStatus: app.status}
		}
		out.Name = DestinationName(o.Value("name"))
	}
	envs, err := moveGet(ctx, req, "envs", r.path+"/envs")
	if err != nil {
		return MoveRead{}, err
	}
	rows, err := parseMoveRows(envs)
	if err != nil {
		return MoveRead{}, err
	}
	out.Rows = rows
	return out, nil
}

// moveGet is one GET with the move's retry rule; an answer other than 2xx
// is a *MoveReadError.
func moveGet(ctx context.Context, req *Request, step, path string) (*response, error) {
	if err := req.beforeRead(ctx); err != nil {
		return nil, err
	}
	res, err := coolifyRequest(ctx, req, "GET", path, nil)
	if retryable(res, err) && ctx.Err() == nil {
		timer := time.NewTimer(MoveRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
			if err := req.beforeRead(ctx); err != nil {
				return nil, err
			}
			res, err = coolifyRequest(ctx, req, "GET", path, nil)
		}
	}
	if err != nil {
		var ae *AdapterError
		if errors.As(err, &ae) {
			return nil, &MoveReadError{Step: step, Reason: MoveUnreachable, Cause: err}
		}
		return nil, err
	}
	if res.ok() {
		return res, nil
	}
	return nil, &MoveReadError{Step: step, Reason: moveStatusReason(res), HTTPStatus: res.status}
}

func (r *Request) beforeRead(ctx context.Context) error {
	if r.BeforeRead == nil {
		return nil
	}
	return r.BeforeRead(ctx)
}

func retryable(res *response, err error) bool {
	if err != nil {
		var ae *AdapterError
		return errors.As(err, &ae)
	}
	return res.status >= 500 && res.status <= 599
}

// moveStatusReason classifies a refused answer. A 403's message is matched
// against what Coolify 4.7 says for each refusal, never repeated: a token
// without the route's permission (its abilities), a token limited to some
// projects on a team-level route (its scope), a resource policy refusing
// the token's owner, the API turned off, or an address not allowed.
func moveStatusReason(res *response) MoveReadReason {
	switch res.status {
	case 400, 401:
		// 400 is Coolify's "Invalid token." for a token whose team is gone.
		return MoveTokenRejected
	case 404:
		return MoveNotFound
	case 403:
		message := ""
		if body, ok := res.jsonBody(); ok {
			if o, isObject := body.(Object); isObject {
				message, _ = o.Value("message").(string)
			}
		}
		m := asciiLower(message)
		switch {
		case strings.HasPrefix(m, "missing required permissions"):
			return MoveAbilityDenied
		case strings.Contains(m, "limited to selected projects"):
			return MoveScopeDenied
		case strings.Contains(m, "this action is unauthorized"):
			return MoveResourceDenied
		case strings.Contains(m, "api is disabled"):
			return MoveAPIDisabled
		case strings.Contains(m, "not allowed to access the api"):
			return MoveAddressNotAllowed
		}
		return MoveForbidden
	}
	return MoveUnexpectedStatus
}

// parseMoveRows reads the env list exactly: an array of objects, each with
// a string uuid and key, a value absent, null or a string, a comment
// absent, null or a string, and each flag absent or a boolean. Anything
// else, or two production rows with the same key, stops the move.
func parseMoveRows(res *response) ([]MoveRow, error) {
	malformed := &MoveReadError{Step: "envs", Reason: MoveMalformed, HTTPStatus: res.status}
	parsed, ok := res.jsonBody()
	list, isArray := parsed.([]any)
	if !ok || !isArray {
		return nil, malformed
	}
	rows := make([]MoveRow, 0, len(list))
	production := map[string]bool{}
	for _, e := range list {
		o, isObject := e.(Object)
		if !isObject {
			return nil, malformed
		}
		uuid, uuidOK := o.Value("uuid").(string)
		key, keyOK := o.Value("key").(string)
		if !uuidOK || !keyOK || uuid == "" || key == "" {
			return nil, malformed
		}
		flags := map[string]*bool{}
		for _, f := range moveFlags {
			v, has := o.Get(f)
			if !has {
				continue
			}
			b, isBool := v.(bool)
			if !isBool {
				return nil, malformed
			}
			flags[f] = &b
		}
		row := MoveRow{UUID: uuid, Key: key, Literal: flags["is_literal"], Multiline: flags["is_multiline"],
			BuildTime: flags["is_buildtime"], Runtime: flags["is_runtime"], ShownOnce: flags["is_shown_once"], raw: o}
		row.Preview = flags["is_preview"] != nil && *flags["is_preview"]
		switch c, has := o.Get("comment"); {
		case !has || c == nil:
		case isString(c):
			s := c.(string)
			row.Comment = &s
		default:
			return nil, malformed
		}
		v, has := o.Get("value")
		switch {
		case !has && row.ShownOnce != nil && *row.ShownOnce:
			row.State = MoveLocked
		case !has:
			row.State = MoveWithheld
		case v == nil:
			row.State = MoveNull
		case isString(v) && v.(string) == "":
			row.State = MoveEmpty
		case isString(v):
			row.State, row.Value = MoveValue, v.(string)
		default:
			return nil, malformed
		}
		if !row.Preview {
			if production[key] {
				return nil, &MoveReadError{Step: "envs", Reason: MoveAmbiguousKey, HTTPStatus: res.status, Key: key}
			}
			production[key] = true
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}
