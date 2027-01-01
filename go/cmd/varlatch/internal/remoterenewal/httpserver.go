// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Proof operations (Decision 2), as the server names them.
const (
	opEnrollmentCreate = "enrollment.create"
	opEnrollmentStatus = "enrollment.status"
	opRenewalCreate    = "renewal.create"
	opRenewalStatus    = "renewal.status"
	opRenewalCancel    = "renewal.cancel"
)

// ProofHeader carries a machine proof, ProofMLDSA65Header the ML-DSA-65
// signature of the same message when the machine enrolled such a key: a
// header of its own, which an older server ignores.
const (
	ProofHeader        = "Varlatch-Renewal-Proof"
	ProofMLDSA65Header = "Varlatch-Renewal-Proof-ML-DSA-65"
)

// proofMLDSAContext is the ML-DSA-65 signature's context string.
const proofMLDSAContext = "varlatch-renewal-proof"

// capMLDSA65 is the capability of a server that takes an ML-DSA-65 key.
const capMLDSA65 = "auth.remote-renewal.ml-dsa-65"

// capMachineName is the capability of a server that takes a machine's name.
const capMachineName = "auth.remote-renewal.machine-name"

// ProofMessage is the message a proof signs, one value per line:
// varlatch-renewal-proof-v1, the operation, the method, the request path
// without its query, the installation id, the hex SHA-256 of the bearer
// presented, the operation id, the hex SHA-256 of the body as sent, and the
// time in Unix seconds.
func ProofMessage(operation, method, path, installationID, bearer, operationID string, body []byte, t int64) []byte {
	sum := sha256.Sum256(body)
	return []byte(strings.Join([]string{
		"varlatch-renewal-proof-v1", operation, method, path, installationID, TokenHash(bearer), operationID,
		hex.EncodeToString(sum[:]), strconv.FormatInt(t, 10),
	}, "\n"))
}

// Proof is a proof's headers.
func Proof(key Signer, operation, method, path, installationID, bearer, operationID string, body []byte, t int64) ([]apiclient.Header, error) {
	message := ProofMessage(operation, method, path, installationID, bearer, operationID, body, t)
	sig := ed25519.Sign(key.Ed25519, message)
	headers := []apiclient.Header{{
		Name:  ProofHeader,
		Value: "v1; t=" + strconv.FormatInt(t, 10) + "; op=" + operationID + "; sig=" + base64.RawURLEncoding.EncodeToString(sig),
	}}
	if key.MLDSA65 != nil {
		sig, err := key.MLDSA65.Sign(nil, message, &mldsa.Options{Context: proofMLDSAContext})
		if err != nil {
			return nil, err
		}
		headers = append(headers, apiclient.Header{Name: ProofMLDSA65Header, Value: base64.RawURLEncoding.EncodeToString(sig)})
	}
	return headers, nil
}

// HTTPServer is Server over the API.
type HTTPServer struct {
	// Client makes a client for the bearer.
	Client func(bearer string) *apiclient.Client
	// Now is the proof's clock.
	Now func() time.Time

	mu   sync.Mutex
	meta *serverMeta
}

// serverMeta is what a machine call needs of GET /v1/meta.
type serverMeta struct {
	installationID string
	capabilities   []any
}

// readMeta is the server's GET /v1/meta, read once.
func (h *HTTPServer) readMeta(ctx context.Context) (*serverMeta, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.meta != nil {
		return h.meta, nil
	}
	meta, err := h.Client("").Meta(ctx)
	if err != nil {
		return nil, classify(err)
	}
	out := &serverMeta{installationID: field(meta, "installationId")}
	if out.installationID == "" {
		return nil, &CallError{Kind: KindTooOld, Message: "the server names no installation id (GET /v1/meta): it is too old for remote renewal"}
	}
	capabilities, _ := jsval.Get(meta, "capabilities")
	out.capabilities, _ = capabilities.([]any)
	h.meta = out
	return out, nil
}

func (h *HTTPServer) TakesMLDSA65(ctx context.Context) (bool, error) {
	return h.has(ctx, capMLDSA65)
}

func (h *HTTPServer) TakesMachineName(ctx context.Context) (bool, error) {
	return h.has(ctx, capMachineName)
}

func (h *HTTPServer) has(ctx context.Context, capability string) (bool, error) {
	meta, err := h.readMeta(ctx)
	if err != nil {
		return false, err
	}
	return slices.Contains(meta.capabilities, any(capability)), nil
}

// signed sends a machine call: the proof over exactly what is sent.
func (h *HTTPServer) signed(ctx context.Context, operation, method, path, query, bearer string, key Signer, operationID string, body []byte) (any, error) {
	meta, err := h.readMeta(ctx)
	if err != nil {
		return nil, err
	}
	c := h.Client(bearer)
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	proof, err := Proof(key, operation, method, c.RequestPath(path), meta.installationID, bearer, operationID, body, now().Unix())
	if err != nil {
		return nil, err
	}
	target := path
	if query != "" {
		target += "?" + query
	}
	v, err := c.RequestBytes(ctx, method, target, body, proof)
	if err != nil {
		return nil, classify(err)
	}
	return v, nil
}

func (h *HTTPServer) CreateEnrollment(ctx context.Context, bearer string, key Signer, operationID string, body []byte) (*Enrollment, error) {
	v, err := h.signed(ctx, opEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", "", bearer, key, operationID, body)
	if err != nil {
		return nil, err
	}
	return enrollmentOf(v), nil
}

func (h *HTTPServer) EnrollmentStatus(ctx context.Context, bearer string, key Signer, operationID string) (*Enrollment, error) {
	v, err := h.signed(ctx, opEnrollmentStatus, "GET", "/v1/auth/renewal-enrollments", "operation_id="+url.QueryEscape(operationID), bearer, key, operationID, nil)
	if err != nil {
		return nil, err
	}
	return enrollmentOf(v), nil
}

func (h *HTTPServer) CreateRenewal(ctx context.Context, bearer string, key Signer, operationID string, body []byte) (*State, error) {
	v, err := h.signed(ctx, opRenewalCreate, "POST", "/v1/auth/renewals", "", bearer, key, operationID, body)
	if err != nil {
		return nil, err
	}
	return stateOf(v), nil
}

func (h *HTTPServer) RenewalStatus(ctx context.Context, bearer string, key Signer, operationID string) (*State, error) {
	v, err := h.signed(ctx, opRenewalStatus, "GET", "/v1/auth/renewals", "operation_id="+url.QueryEscape(operationID), bearer, key, operationID, nil)
	if err != nil {
		return nil, err
	}
	return stateOf(v), nil
}

func (h *HTTPServer) CancelRenewal(ctx context.Context, bearer string, key Signer, operationID, requestID string) (*State, error) {
	v, err := h.signed(ctx, opRenewalCancel, "DELETE", "/v1/auth/renewals/"+apiclient.EncodeURIComponent(requestID), "", bearer, key, operationID, nil)
	if err != nil {
		return nil, err
	}
	return stateOf(v), nil
}

func (h *HTTPServer) EndChains(ctx context.Context, bearers []string) (answer, machineName string, err error) {
	if len(bearers) == 0 {
		return EndUnknown, "", nil
	}
	var body []byte
	if len(bearers) > 1 {
		body, _ = json.Marshal(map[string][]string{"tokens": bearers[1:]})
	}
	v, err := h.Client(bearers[0]).RequestBytes(ctx, "POST", "/v1/auth/renewal-chains/end", body, nil)
	if err != nil {
		return "", "", classify(err)
	}
	status, _ := jsval.Get(v, "status")
	switch status {
	case EndEnded, EndNotTip, EndUnknown:
		return status.(string), field(v, "machineName"), nil
	}
	return "", "", &CallError{Kind: KindOther, Message: "the server's answer to ending the chain is not one this CLI knows"}
}

func (h *HTTPServer) Activate(ctx context.Context, bearer string) error {
	_, err := h.Client(bearer).RequestBytes(ctx, "GET", "/v1/me", nil, nil)
	if err == nil {
		return nil
	}
	var api *apiclient.APIError
	if errors.As(err, &api) && api.Status == 401 {
		return &CallError{Kind: KindGeneric, Status: 401, Code: str(api.Code), Message: "the renewed session was refused", Err: err}
	}
	return classify(err)
}

func (h *HTTPServer) DisableChain(ctx context.Context, bearer, credentialID string) error {
	_, err := h.Client(bearer).RequestBytes(ctx, "POST", "/v1/me/credentials/"+apiclient.EncodeURIComponent(credentialID)+"/remote-renewal/disable", nil, nil)
	if err != nil {
		return classify(err)
	}
	return nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func field(v any, name string) string {
	f, _ := jsval.Get(v, name)
	return str(f)
}

func enrollmentOf(v any) *Enrollment {
	return &Enrollment{
		ID: field(v, "id"), CredentialID: field(v, "credentialId"), Status: field(v, "status"),
		KeyFingerprint: field(v, "keyFingerprint"), ExpiresAt: field(v, "expiresAt"), ChainID: field(v, "chainId"),
		ConfirmURL: field(v, "confirmUrl"),
	}
}

func stateOf(v any) *State {
	st := &State{
		Status: field(v, "status"), ID: field(v, "id"), RequestedAt: field(v, "requestedAt"), ExpiresAt: field(v, "expiresAt"),
		Rule: field(v, "rule"),
	}
	if c, ok := jsval.Get(v, "credential"); ok {
		if _, isObject := c.(jsjson.Object); isObject {
			activated, _ := jsval.Get(c, "activated")
			expired, _ := jsval.Get(c, "expired")
			st.Credential = &Credential{
				ID: field(c, "id"), IssuedAt: field(c, "issuedAt"), ExpiresAt: field(c, "expiresAt"),
				Activated: activated == true, Expired: expired == true,
			}
		}
	}
	if a, ok := jsval.Get(v, "canAsk"); ok {
		if b, isBool := a.(bool); isBool {
			st.CanAsk = &b
		}
	}
	return st
}

// classify turns an API client error into a CallError.
func classify(err error) error {
	var api *apiclient.APIError
	if !errors.As(err, &api) {
		if apiclient.NetworkFailure(err) != "" || apiclient.IsAbort(err) {
			return &CallError{Kind: KindUnreachable, Message: "the server could not be reached (" + networkWhy(err) + ")", Err: err}
		}
		return &CallError{Kind: KindUnreachable, Message: err.Error(), Err: err}
	}
	code := str(api.Code)
	ce := &CallError{Kind: KindOther, Status: api.Status, Code: code, Message: api.Message, Err: err}
	reason, _ := jsval.Get(api.Details, "reason")
	switch {
	case api.Status == 404 && (code == "INTERNAL" || code == "RESOURCE_NOT_FOUND" && api.Message == "Remote renewal not found"):
		// A route an older server does not have: its plain-text 404, which
		// the client reads as INTERNAL; or a server without remote renewal.
		ce.Kind = KindTooOld
	case reason == "bad-proof":
		ce.Kind = KindBadProof
		ce.Proof = field(api.Details, "proof")
	case reason == "renewal-refused" || reason == "enrollment-refused":
		ce.Kind = KindRefused
		ce.Rule = field(api.Details, "rule")
		ce.RetryAfter = field(api.Details, "retryAfter")
		ce.ChainEndsAt = field(api.Details, "chainEndsAt")
	case code == "IDEMPOTENCY_CONFLICT":
		ce.Kind = KindConflict
	case api.Status == 401:
		ce.Kind = KindGeneric
	case code == "MAINTENANCE" || api.Status == 502 || api.Status == 503 || api.Status == 504:
		ce.Kind = KindUnreachable
	}
	return ce
}

func networkWhy(err error) string {
	if apiclient.IsAbort(err) {
		return "no answer in time"
	}
	if why := apiclient.NetworkFailure(err); why != "" {
		return why
	}
	return "network error"
}
