// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Remote renewal (ADR-0074): a machine whose person enrolled it asks, with
// a key it keeps apart from its credential store, for a new credential of
// the same chain; the person approves on their phone with a trusted
// passkey and user verification. This file holds what the routes share:
// the limits, the installation's settings, the machine proof and the
// bearer lookup the machine's routes make instead of Authenticate.
// renewal_enroll.go is enrollment, renewal_request.go a request, its status
// and its cancellation, renewal_approve.go approval and denial, and
// renewal_chain.go ending and turning off a chain.

// Remote renewal limits (ADR-0074 Decisions 1 to 4).
const (
	// RenewalGrace is how long after its expiry an unrevoked credential of a
	// chain that is not remembered may still ask (Decision 2).
	RenewalGrace = 24 * time.Hour
	// renewalRequestLife is how long a request stays pending.
	renewalRequestLife = 10 * time.Minute
	// renewalEnrollmentLife is how long an enrollment can be confirmed.
	renewalEnrollmentLife = 10 * time.Minute
	// renewalChallengeLife is how long a passkey challenge lasts.
	renewalChallengeLife = 5 * time.Minute
	// RenewalProofSkew is how far a proof's timestamp may be from varlatchd's clock.
	RenewalProofSkew = 5 * time.Minute
	// renewalChainMinLeft is how much of the chain's maximum age must be
	// left for a new request.
	renewalChainMinLeft = 30 * time.Minute
	// renewalDenyCooldown is how long after a denial its source may not ask.
	renewalDenyCooldown = time.Hour
	// The quotas (ADR-0082 Decision 3), next to one waiting request per
	// machine: a day's requests of one machine, and a person's waiting
	// requests and a day's over all their machines.
	renewalPerMachinePerDay = 10
	renewalPendingPerPerson = 20
	renewalPerPersonPerDay  = 100
	renewalQuotaWindow      = 24 * time.Hour
	// renewalMinQuote is how far ahead an approved expiry must be, and
	// renewalQuoteSlack how much later than now plus the renewal length a
	// quote computed a few minutes ago may be (Decision 3).
	renewalMinQuote   = 10 * time.Minute
	renewalQuoteSlack = 5 * time.Minute
)

// Remote renewal settings bounds (Decision 4), in seconds.
const (
	RenewalLengthDefault = 7200
	RenewalLengthMin     = 1800
	RenewalLengthMax     = 86_400
	ChainMaxAgeDefault   = 604_800
	ChainMaxAgeMin       = 86_400
	ChainMaxAgeMax       = 2_592_000
)

// Remembered machine settings bounds (ADR-0082 Decision 3), in seconds.
const (
	RememberedPeriodMin  = 604_800
	RememberedPeriodMax  = 31_536_000
	RememberedSessionMin = 1800
	RememberedSessionMax = 86_400
)

// The installation switch (Decision 7).
const (
	RemoteRenewalAllowed = "allowed"
	RemoteRenewalBlocked = "blocked"
)

// RenewalSettings are the installation's remote renewal settings.
type RenewalSettings struct {
	InstallationID string
	Mode           string
	// LengthSeconds is a renewed credential's lifetime, ChainMaxAgeSeconds
	// how long after its enrollment a chain's credentials may last.
	LengthSeconds      int64
	ChainMaxAgeSeconds int64
	// Remembered is whether a chain its person remembered (ADR-0082
	// Decision 2) gets the longer rules: RememberedPeriodSeconds after its
	// session ended to ask, and sessions of RememberedSessionSeconds.
	Remembered               string
	RememberedPeriodSeconds  int64
	RememberedSessionSeconds int64
	Version                  int64
}

func (r RenewalSettings) blocked() bool { return r.Mode != RemoteRenewalAllowed }

func seconds(n int64) int64 { return n * int64(time.Second/time.Microsecond) }

// chainRules are one chain's limits: how long after its session ended it may
// ask, how long a renewed session lasts and when no session of it may last
// past (0: never).
type chainRules struct {
	window, length, cap int64
}

// rules are the limits of a chain started at startedAt, the one place that
// decides them (ADR-0082 Decision 2): ADR-0074's, or a remembered chain's
// while the installation allows remembering.
func (r RenewalSettings) rules(startedAt int64, rememberedAt sql.NullInt64) chainRules {
	if rememberedAt.Valid && r.Remembered == RemoteRenewalAllowed {
		return chainRules{window: seconds(r.RememberedPeriodSeconds), length: seconds(r.RememberedSessionSeconds)}
	}
	return chainRules{window: micro(RenewalGrace), length: seconds(r.LengthSeconds), cap: startedAt + seconds(r.ChainMaxAgeSeconds)}
}

// askUntil is until when a chain whose session ends or ended at expiresAt
// may ask.
func (c chainRules) askUntil(expiresAt int64) int64 {
	if c.cap == 0 {
		return expiresAt + c.window
	}
	return min(expiresAt+c.window, c.cap-micro(renewalChainMinLeft))
}

// quote is the quoted expiry at now: now plus the session length, at most
// the cap, rounded down to the minute (ADR-0074 Decision 3).
func (c chainRules) quote(now int64) int64 {
	at := now + c.length
	if c.cap != 0 {
		at = min(at, c.cap)
	}
	return roundDownToMinute(at)
}

func renewalSettings(ctx context.Context, db query.DBTX) (RenewalSettings, error) {
	row, err := query.New(db).RemoteRenewalSettings(ctx)
	if err != nil {
		return RenewalSettings{}, err
	}
	return RenewalSettings{
		InstallationID: row.ID, Mode: row.RemoteRenewal, LengthSeconds: row.RemoteRenewalLength,
		ChainMaxAgeSeconds: row.RemoteRenewalChainMaxAge, Remembered: row.RememberedMachines, RememberedPeriodSeconds: row.RememberedPeriod,
		RememberedSessionSeconds: row.RememberedSessionLength, Version: row.RemoteRenewalSettingsVersion,
	}, nil
}

// RemoteRenewalSettings reads the installation's settings.
func (s *Service) RemoteRenewalSettings(ctx context.Context) (RenewalSettings, error) {
	return renewalSettings(ctx, s.store.Reader())
}

// RememberedChange is a change of the remembered machine settings; what is
// nil stays as it is.
type RememberedChange struct {
	Mode           *string
	PeriodSeconds  *int64
	SessionSeconds *int64
}

func (c RememberedChange) check() error {
	switch {
	case c.Mode != nil && *c.Mode != RemoteRenewalAllowed && *c.Mode != RemoteRenewalBlocked:
		return domainerr.New("VALIDATION_FAILED", `remembered: must be "allowed" or "blocked"`)
	case c.PeriodSeconds != nil && (*c.PeriodSeconds < RememberedPeriodMin || *c.PeriodSeconds > RememberedPeriodMax):
		return domainerr.New("VALIDATION_FAILED", "rememberedPeriodSeconds: must be 604800 (7 days) to 31536000 (365 days)")
	case c.SessionSeconds != nil && (*c.SessionSeconds < RememberedSessionMin || *c.SessionSeconds > RememberedSessionMax):
		return domainerr.New("VALIDATION_FAILED", "rememberedSessionSeconds: must be 1800 (30 minutes) to 86400 (24 hours)")
	}
	return nil
}

// ChangeRemoteRenewalSettings is an Installation Admin's change of the
// settings, in one write job with installation.remote_renewal_changed;
// expectedVersion, when set, must be the version now (VERSION_CONFLICT
// otherwise). A change constrains future approvals only (Decision 4).
func (s *Service) ChangeRemoteRenewalSettings(ctx context.Context, p *Principal, mode string, lengthSeconds, chainMaxAgeSeconds int64, remembered RememberedChange, expectedVersion *int64, requestID string) (RenewalSettings, error) {
	if p == nil || p.Identity.Kind != "human" || !p.Identity.InstallationAdmin {
		return RenewalSettings{}, domainerr.New("PERMISSION_DENIED", "Only an Installation Admin may change the remote renewal settings")
	}
	if mode != RemoteRenewalAllowed && mode != RemoteRenewalBlocked {
		return RenewalSettings{}, domainerr.New("VALIDATION_FAILED", `mode: must be "allowed" or "blocked"`)
	}
	if lengthSeconds < RenewalLengthMin || lengthSeconds > RenewalLengthMax {
		return RenewalSettings{}, domainerr.New("VALIDATION_FAILED", "lengthSeconds: must be 1800 (30 minutes) to 86400 (24 hours)")
	}
	if chainMaxAgeSeconds < ChainMaxAgeMin || chainMaxAgeSeconds > ChainMaxAgeMax {
		return RenewalSettings{}, domainerr.New("VALIDATION_FAILED", "chainMaxAgeSeconds: must be 86400 (1 day) to 2592000 (30 days)")
	}
	if err := remembered.check(); err != nil {
		return RenewalSettings{}, err
	}
	var out RenewalSettings
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		before, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		expected := before.Version
		if expectedVersion != nil {
			expected = *expectedVersion
		}
		n, err := q.SetRemoteRenewalSettings(ctx, query.SetRemoteRenewalSettingsParams{
			Mode: mode, Length: lengthSeconds, ChainMaxAge: chainMaxAgeSeconds, ExpectedVersion: expected,
			RememberedMachines: orElse(remembered.Mode, before.Remembered), RememberedPeriod: orElse(remembered.PeriodSeconds, before.RememberedPeriodSeconds),
			RememberedSessionLength: orElse(remembered.SessionSeconds, before.RememberedSessionSeconds),
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return &domainerr.Error{Code: "VERSION_CONFLICT", Message: "The remote renewal settings changed meanwhile; read them again",
				Details: jsvalue.Object{{Key: "currentVersion", Value: before.Version}}}
		}
		out, err = renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		return record(ctx, tx, audit.Event{
			Type: "installation.remote_renewal_changed", Decision: audit.Info, ActorIdentityID: &p.Identity.ID, RequestID: &requestID,
			Metadata: jsvalue.Object{
				{Key: "mode", Value: out.Mode}, {Key: "renewalLengthSeconds", Value: out.LengthSeconds},
				{Key: "chainMaxAgeSeconds", Value: out.ChainMaxAgeSeconds}, {Key: "version", Value: out.Version},
				{Key: "previousMode", Value: before.Mode}, {Key: "previousRenewalLengthSeconds", Value: before.LengthSeconds},
				{Key: "previousChainMaxAgeSeconds", Value: before.ChainMaxAgeSeconds},
				{Key: "remembered", Value: out.Remembered}, {Key: "rememberedPeriodSeconds", Value: out.RememberedPeriodSeconds},
				{Key: "rememberedSessionSeconds", Value: out.RememberedSessionSeconds},
				{Key: "previousRemembered", Value: before.Remembered}, {Key: "previousRememberedPeriodSeconds", Value: before.RememberedPeriodSeconds},
				{Key: "previousRememberedSessionSeconds", Value: before.RememberedSessionSeconds},
			},
		})
	})
	return out, err
}

// Proof operations: what a machine proof is for (Decision 2).
const (
	ProofEnrollmentCreate = "enrollment.create"
	ProofEnrollmentStatus = "enrollment.status"
	ProofEnrollmentCancel = "enrollment.cancel"
	ProofRenewalCreate    = "renewal.create"
	ProofRenewalStatus    = "renewal.status"
	ProofRenewalCancel    = "renewal.cancel"
)

// proofVersion starts every signed message.
const proofVersion = "varlatch-renewal-proof-v1"

// Proof is a machine proof as a request carries it: the
// Varlatch-Renewal-Proof header ("v1; t=<unix seconds>; op=<operation id>;
// sig=<Ed25519 signature, base64url>") and what the route adds.
type Proof struct {
	// Operation is the proof operation (ProofRenewalCreate, ...).
	Operation string
	// Method and Path are the request's method and canonical path (the
	// path the route matched, no query).
	Method, Path string
	// OperationID is the machine's operation id.
	OperationID string
	// Body is the request body as sent (nil for none).
	Body []byte
	// Timestamp is the proof's time, Unix seconds.
	Timestamp int64
	// Signature is the Ed25519 signature, SignatureMLDSA65 the ML-DSA-65
	// one over the same message (nil for none): the
	// Varlatch-Renewal-Proof-ML-DSA-65 header, base64url. A key enrolled
	// with an ML-DSA-65 key needs both.
	Signature        []byte
	SignatureMLDSA65 []byte
}

// MachineKey is a machine's public key as it enrolled it, base64url:
// Ed25519, and ML-DSA-65 ("" for a machine that enrolled none).
type MachineKey struct {
	Ed25519, MLDSA65 string
}

// ProofMLDSAContext is the ML-DSA-65 signature's context string.
const ProofMLDSAContext = "varlatch-renewal-proof"

// ParseProofHeader reads the Varlatch-Renewal-Proof header; ok is false
// when it is missing or malformed.
func ParseProofHeader(h string) (timestamp int64, operationID string, signature []byte, ok bool) {
	parts := strings.Split(h, ";")
	if len(parts) != 4 || strings.TrimSpace(parts[0]) != "v1" {
		return 0, "", nil, false
	}
	seen := map[string]string{}
	for _, part := range parts[1:] {
		k, v, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found || seen[k] != "" || v == "" {
			return 0, "", nil, false
		}
		seen[k] = v
	}
	t, err := strconv.ParseInt(seen["t"], 10, 64)
	if err != nil {
		return 0, "", nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(seen["sig"])
	if err != nil || len(sig) != ed25519.SignatureSize || !validOperationID(seen["op"]) {
		return 0, "", nil, false
	}
	return t, seen["op"], sig, true
}

// ProofMessage is the message a machine signs: the proof's version, the
// operation, the method and canonical path, the installation id, the hex
// SHA-256 of the bearer token the call presents, the operation id, the hex
// SHA-256 of the body and the timestamp, one per line.
func ProofMessage(installationID, presentedTokenHash string, p Proof) []byte {
	body := sha256.Sum256(p.Body)
	return []byte(strings.Join([]string{
		proofVersion, p.Operation, p.Method, p.Path, installationID, presentedTokenHash, p.OperationID,
		hex.EncodeToString(body[:]), strconv.FormatInt(p.Timestamp, 10),
	}, "\n"))
}

// Proof failures (bad-proof): a bad signature or one over another
// operation, and a timestamp outside RenewalProofSkew.
const (
	ProofBadSignature = "signature"
	ProofBadTimestamp = "timestamp"
)

// verifyProof checks a proof with an enrolled key, every signature the key
// needs; "" when it verifies.
func verifyProof(publicKey MachineKey, installationID, tokenHash string, p Proof, now time.Time) string {
	key, err := base64.RawURLEncoding.DecodeString(publicKey.Ed25519)
	if err != nil || len(key) != ed25519.PublicKeySize || len(p.Signature) != ed25519.SignatureSize {
		return ProofBadSignature
	}
	message := ProofMessage(installationID, tokenHash, p)
	if !ed25519.Verify(ed25519.PublicKey(key), message, p.Signature) {
		return ProofBadSignature
	}
	if publicKey.MLDSA65 != "" {
		key, err := mldsa65Key(publicKey.MLDSA65)
		if err != nil || mldsa.Verify(key, message, p.SignatureMLDSA65, &mldsa.Options{Context: ProofMLDSAContext}) != nil {
			return ProofBadSignature
		}
	}
	if d := now.Sub(time.Unix(p.Timestamp, 0)); d > RenewalProofSkew || d < -RenewalProofSkew {
		return ProofBadTimestamp
	}
	return ""
}

// ErrRenewalBearer is the generic refusal (Decision 2): the bearer is
// unknown, or nothing of it is left to answer for.
var ErrRenewalBearer = domainerr.New("INVALID_CREDENTIAL", "Credential is invalid, revoked, or expired")

// badProof is the bad-proof refusal of a bearer the server recognizes: never
// terminal for the machine.
func badProof(failure string) error {
	msg := "The machine proof does not verify with this machine's key: the key does not match the one enrolled for this session"
	if failure == ProofBadTimestamp {
		msg = "The machine proof's time is more than 5 minutes from the server's: this machine's clock may be wrong"
	}
	return &domainerr.Error{Code: "PERMISSION_DENIED", Message: msg,
		Details: jsvalue.Object{{Key: "reason", Value: "bad-proof"}, {Key: "proof", Value: failure}}}
}

// presented is a bearer the machine's routes resolved: the credential row
// CredentialByTokenHash reads, in any state, and the token's hash.
type presented struct {
	row       query.CredentialByTokenHashRow
	tokenHash string
}

// lookupBearer resolves a bearer for the machine's routes. It never
// produces a Principal, never counts a use and never updates last_used_at;
// nil when no credential has the token (the generic refusal).
func (s *Service) lookupBearer(ctx context.Context, token string) (*presented, error) {
	if token == "" {
		return nil, nil
	}
	digest := HashToken(token)
	row, err := query.New(s.store.Reader()).CredentialByTokenHash(ctx, digest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &presented{row: row, tokenHash: digest}, nil
}

// lookupProved resolves the bearer of a machine call that must carry a
// proof: the generic refusal for an unknown bearer, and bad-proof for a
// known one whose Varlatch-Renewal-Proof header is missing or malformed, so
// that nothing is looked up by an operation id no proof names.
func (s *Service) lookupProved(ctx context.Context, call MachineCall) (*presented, error) {
	pr, err := s.lookupBearer(ctx, call.Token)
	if err != nil || pr == nil {
		return nil, errors.Join(err, ErrRenewalBearer)
	}
	if len(call.Proof.Signature) == 0 {
		return nil, badProof(ProofBadSignature)
	}
	return pr, nil
}

// ExerciseOnlyBearer is the exercise-only credential (ADR-0060) token
// resolves to, or nil. The machine routes resolve their bearers themselves,
// so they refuse one here as the middleware refuses it everywhere but the
// exercise. Only a token stored with ExercisePrefix is resolved, as
// AuthenticateExercise resolves it; any other credential is not touched.
func (s *Service) ExerciseOnlyBearer(ctx context.Context, token string) (*Principal, error) {
	if token == "" {
		return nil, nil
	}
	if _, err := query.New(s.store.Reader()).CredentialByTokenHash(ctx, ExercisePrefix+HashToken(token)); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	p, _, err := s.AuthenticateExercise(ctx, token)
	if err != nil || p == nil || p.Credential.ExerciseOnly == nil {
		return nil, err
	}
	return p, nil
}

// validOperationID is an operation id's form: 16 to 128 characters of
// base64url's alphabet.
func validOperationID(id string) bool {
	if len(id) < 16 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// validPublicKey is an Ed25519 public key in base64url without padding.
func validPublicKey(k string) bool {
	b, err := base64.RawURLEncoding.DecodeString(k)
	return err == nil && len(b) == ed25519.PublicKeySize && base64.RawURLEncoding.EncodeToString(b) == k
}

// mldsa65Key reads an ML-DSA-65 public key in base64url without padding.
func mldsa65Key(k string) (*mldsa.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), b)
}

// validMLDSA65Key is an ML-DSA-65 public key in base64url without padding.
func validMLDSA65Key(k string) bool {
	key, err := mldsa65Key(k)
	return err == nil && base64.RawURLEncoding.EncodeToString(key.Bytes()) == k
}

// KeyFingerprint is a machine key's fingerprint: the hex SHA-256 of its 32
// Ed25519 bytes.
func KeyFingerprint(publicKey string) string {
	b, _ := base64.RawURLEncoding.DecodeString(publicKey)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// bodyHash is the hex SHA-256 of a body as sent: an operation's identity.
func bodyHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// roundDownToMinute rounds a time in microseconds down to the minute.
func roundDownToMinute(micros int64) int64 {
	minute := int64(time.Minute / time.Microsecond)
	return micros - micros%minute
}

func orElse[T any](v *T, otherwise T) T {
	if v == nil {
		return otherwise
	}
	return *v
}

// chainRulesOf are the rules of c's chain.
func chainRulesOf(c query.RenewalCredentialRow, settings RenewalSettings) chainRules {
	return settings.rules(c.ChainStartedAt.Int64, c.RememberedAt)
}

// nullTime is a time column.
func nullTime(micros int64) sql.NullInt64 { return sql.NullInt64{Int64: micros, Valid: true} }

// asInt reads an aggregate sqlc gives as an interface: an int64, or false
// for NULL.
func asInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case float64:
		return int64(n), true
	case nil:
		return 0, false
	}
	return 0, false
}

func micro(d time.Duration) int64 { return d.Microseconds() }

// RenewalNotice is what a committed request hands its notification
// (Decision 8): never a token, proof or candidate hash. Dashboard is the
// dashboard's address and Page the request's page on it; Email is the
// person's sign-in email, empty when they have none.
type RenewalNotice struct {
	RequestID         string
	IdentityID        string
	Machine           string
	EstimateExpiresAt int64
	Email             string
	Dashboard         string
	Page              string
}

// RenewalNotifier queues a committed request's notification and forgets
// it once the request closes (ADR-0074 Decision 8). Both are called after
// the write job committed and must not block.
type RenewalNotifier interface {
	RenewalRequested(ctx context.Context, n RenewalNotice)
	RenewalClosed(requestID string)
}

// SetRenewalNotifier sets where committed requests queue their
// notification; nil queues none. Call it before serving.
func (s *Service) SetRenewalNotifier(n RenewalNotifier) { s.renewalNotifier = n }

func (s *Service) notifyRenewal(ctx context.Context, n RenewalNotice) {
	if s.renewalNotifier != nil {
		s.renewalNotifier.RenewalRequested(ctx, n)
	}
}

// closedRequests holds the requests one write job closed, so their
// notifications are dropped once it commits (writeClosing).
type closedRequests struct{ ids []string }

type closedRequestsKey struct{}

// noteClosed records, in a write job run by writeClosing, that it closed
// request id. Every statement closing a pending request calls it.
func noteClosed(ctx context.Context, id string) {
	if c, ok := ctx.Value(closedRequestsKey{}).(*closedRequests); ok {
		c.ids = append(c.ids, id)
	}
}

// writeClosing runs fn as one write job, as store.Write does, for jobs
// that can close renewal requests: once it committed, the notification
// of every request it closed is dropped. A job that failed closed none.
func (s *Service) writeClosing(ctx context.Context, fn func(ctx context.Context, tx *storage.Tx) error) error {
	closed := &closedRequests{}
	ctx = context.WithValue(ctx, closedRequestsKey{}, closed)
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		closed.ids = closed.ids[:0]
		return fn(ctx, tx)
	})
	if err == nil && s.renewalNotifier != nil {
		for _, id := range closed.ids {
			s.renewalNotifier.RenewalClosed(id)
		}
	}
	return err
}

// renewalEvent records one of remote renewal's audit events with the
// credential, chain and request it is about.
func renewalEvent(ctx context.Context, tx query.DBTX, typ, actor, credentialID, chainID, requestID string, auditRequest *string, metadata jsvalue.Object) error {
	e := audit.Event{Type: typ, Decision: audit.Info, RequestID: auditRequest}
	if actor != "" {
		e.ActorIdentityID = &actor
	}
	if credentialID != "" {
		e.CredentialID = audit.Value(credentialID)
	}
	resource := jsvalue.Object{}
	if credentialID != "" {
		resource = append(resource, jsvalue.Member{Key: "credentialId", Value: credentialID})
	}
	if chainID != "" {
		resource = append(resource, jsvalue.Member{Key: "chainId", Value: chainID})
	}
	if requestID != "" {
		resource = append(resource, jsvalue.Member{Key: "renewalRequestId", Value: requestID})
	}
	e.Resource = resource
	e.Metadata = metadata
	return record(ctx, tx, e)
}

// machineName is what a machine is called: the name its person gave it,
// else its session's.
func machineName(given, name, client sql.NullString) string {
	switch {
	case given.Valid:
		return given.String
	case name.Valid && name.String != "" && (!genericSessionName(name.String) || client.String == ""):
		return name.String
	case client.Valid && client.String != "":
		return client.String
	}
	return "a machine"
}

func ensure(cond bool, format string, args ...any) error {
	if cond {
		return nil
	}
	return fmt.Errorf(format, args...)
}
