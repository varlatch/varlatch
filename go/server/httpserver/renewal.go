// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Remote renewal (ADR-0074), varlatchd only. The machine's routes under
// /v1/auth/renewal* resolve their bearer themselves, in any state, and
// check a machine proof (auth.MachineCall): the middleware does not
// authenticate them, and they read their own body and query, which the
// proof covers. The person's routes under /v1/me take the dashboard's
// session bearer. Every answer is no-store.

const (
	createRenewalEnrollmentPattern    = "POST /v1/auth/renewal-enrollments"
	renewalEnrollmentStatusPattern    = "GET /v1/auth/renewal-enrollments"
	cancelRenewalEnrollmentPattern    = "POST /v1/auth/renewal-enrollments/cancel"
	createRenewalPattern              = "POST /v1/auth/renewals"
	renewalStatusPattern              = "GET /v1/auth/renewals"
	cancelRenewalPattern              = "DELETE /v1/auth/renewals/{renewal}"
	endRenewalChainsPattern           = "POST /v1/auth/renewal-chains/end"
	listMyMachinesPattern             = "GET /v1/me/machines"
	renameMyMachinePattern            = "PATCH /v1/me/machines/{machine}"
	startRememberMachinePattern       = "POST /v1/me/machines/{machine}/remember/options"
	rememberMachinePattern            = "POST /v1/me/machines/{machine}/remember"
	forgetMachinePattern              = "DELETE /v1/me/machines/{machine}/remember"
	listMyRenewalsPattern             = "GET /v1/me/renewals"
	getMyRenewalPattern               = "GET /v1/me/renewals/{renewal}"
	startRenewalApprovalPattern       = "POST /v1/me/renewals/{renewal}/options"
	approveRenewalPattern             = "POST /v1/me/renewals/{renewal}/approve"
	startSeveralApprovalPattern       = "POST /v1/me/renewal-approvals/options"
	approveSeveralPattern             = "POST /v1/me/renewal-approvals"
	denyRenewalPattern                = "POST /v1/me/renewals/{renewal}/deny"
	getMyRenewalEnrollmentPattern     = "GET /v1/me/renewal-enrollments/{enrollment}"
	startEnrollmentConfirmPattern     = "POST /v1/me/renewal-enrollments/{enrollment}/options"
	confirmRenewalEnrollmentPattern   = "POST /v1/me/renewal-enrollments/{enrollment}/confirm"
	disableRemoteRenewalPattern       = "POST /v1/me/credentials/{credential}/remote-renewal/disable"
	getRemoteRenewalSettingsPattern   = "GET /v1/installation/remote-renewal"
	changeRemoteRenewalSettingPattern = "PUT /v1/installation/remote-renewal"
)

// renewalOperations are the remote renewal operations, all no-store.
var renewalOperations = []string{
	createRenewalEnrollmentPattern, renewalEnrollmentStatusPattern, cancelRenewalEnrollmentPattern,
	createRenewalPattern, renewalStatusPattern, cancelRenewalPattern, endRenewalChainsPattern,
	listMyMachinesPattern, renameMyMachinePattern, startRememberMachinePattern, rememberMachinePattern, forgetMachinePattern,
	listMyRenewalsPattern, getMyRenewalPattern, startRenewalApprovalPattern, approveRenewalPattern, denyRenewalPattern,
	startSeveralApprovalPattern, approveSeveralPattern,
	getMyRenewalEnrollmentPattern, startEnrollmentConfirmPattern, confirmRenewalEnrollmentPattern,
	disableRemoteRenewalPattern, getRemoteRenewalSettingsPattern, changeRemoteRenewalSettingPattern,
}

// machineRenewalPatterns resolve their bearer themselves (authenticates).
var machineRenewalPatterns = []string{
	createRenewalEnrollmentPattern, renewalEnrollmentStatusPattern, cancelRenewalEnrollmentPattern,
	createRenewalPattern, renewalStatusPattern, cancelRenewalPattern, endRenewalChainsPattern,
}

func init() {
	for _, p := range renewalOperations {
		noStore[p] = true
	}
	for _, p := range machineRenewalPatterns {
		readsItself[p] = true
	}
	boundQuery[renewalEnrollmentStatusPattern] = "operation_id=_"
	boundQuery[renewalStatusPattern] = "operation_id=_"
}

// machineRenewalRoute is whether method and path are one of the machine's
// remote renewal routes, which the middleware does not authenticate.
func machineRenewalRoute(method, p string) bool {
	switch {
	case method == http.MethodPost && (p == "/v1/auth/renewal-enrollments" || p == "/v1/auth/renewal-enrollments/cancel" ||
		p == "/v1/auth/renewals" || p == "/v1/auth/renewal-chains/end"):
		return true
	case method == http.MethodGet && (p == "/v1/auth/renewal-enrollments" || p == "/v1/auth/renewals"):
		return true
	case method == http.MethodDelete && strings.HasPrefix(p, "/v1/auth/renewals/"):
		rest := strings.TrimPrefix(p, "/v1/auth/renewals/")
		return rest != "" && !strings.Contains(rest, "/")
	}
	return false
}

func (r reply) VisitCreateRenewalEnrollmentResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitGetRenewalEnrollmentStatusResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitCancelRenewalEnrollmentResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitCreateRenewalResponse(w http.ResponseWriter) error           { return r.visit(w) }
func (r reply) VisitGetRenewalStatusResponse(w http.ResponseWriter) error        { return r.visit(w) }
func (r reply) VisitCancelRenewalResponse(w http.ResponseWriter) error           { return r.visit(w) }
func (r reply) VisitEndRenewalChainsResponse(w http.ResponseWriter) error        { return r.visit(w) }
func (r reply) VisitListMyMachinesResponse(w http.ResponseWriter) error          { return r.visit(w) }
func (r reply) VisitRenameMyMachineResponse(w http.ResponseWriter) error         { return r.visit(w) }
func (r reply) VisitStartRememberMyMachineResponse(w http.ResponseWriter) error  { return r.visit(w) }
func (r reply) VisitRememberMyMachineResponse(w http.ResponseWriter) error       { return r.visit(w) }
func (r reply) VisitForgetMyMachineResponse(w http.ResponseWriter) error         { return r.visit(w) }
func (r reply) VisitListMyRenewalsResponse(w http.ResponseWriter) error          { return r.visit(w) }
func (r reply) VisitGetMyRenewalResponse(w http.ResponseWriter) error            { return r.visit(w) }
func (r reply) VisitStartRenewalApprovalResponse(w http.ResponseWriter) error    { return r.visit(w) }
func (r reply) VisitApproveRenewalResponse(w http.ResponseWriter) error          { return r.visit(w) }
func (r reply) VisitStartSeveralRenewalApprovalsResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitApproveSeveralRenewalsResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitDenyRenewalResponse(w http.ResponseWriter) error            { return r.visit(w) }
func (r reply) VisitGetMyRenewalEnrollmentResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitStartRenewalEnrollmentConfirmationResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitConfirmRenewalEnrollmentResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitDisableMyCredentialRemoteRenewalResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitGetRemoteRenewalSettingsResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitChangeRemoteRenewalSettingsResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

func (o *operations) renewalAvailable() error {
	if o.s.opts.Auth == nil {
		return domainerr.NotFound("Remote renewal")
	}
	return nil
}

// machineBody decodes a machine route's body as sent; VALIDATION_FAILED
// when it is not a JSON object of the expected members.
func machineBody(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return validation("body: must be a JSON object of the documented members")
	}
	return nil
}

// machineCall is a machine route's bearer and proof. A missing bearer is
// the generic refusal; an exercise-only one is refused as the middleware
// refuses it, before the body is read; a missing or malformed proof is one
// that does not verify, answered as bad-proof for a bearer the server
// knows.
func (o *operations) machineCall(ctx context.Context, operation string) (auth.MachineCall, error) {
	r := httpRequestOf(ctx)
	header := headerValue(r, "Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return auth.MachineCall{}, domainerr.New("AUTHENTICATION_REQUIRED", "Provide a Varlatch bearer credential")
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if err := o.s.refuseExerciseOnly(r, token); err != nil {
		return auth.MachineCall{}, err
	}
	raw := rawOf(ctx)
	call := auth.MachineCall{
		Token: token,
		Proof: auth.Proof{Operation: operation, Method: r.Method, Path: r.URL.Path, Body: raw.body},
		Peer:  devicePeer(ctx), UserAgent: userAgentOf(ctx), RequestID: requestIDOf(r),
	}
	if t, op, sig, ok := auth.ParseProofHeader(headerValue(r, "Varlatch-Renewal-Proof")); ok {
		call.Proof.Timestamp, call.Proof.OperationID, call.Proof.Signature = t, op, sig
		// Malformed is the same as none: a key that needs it refuses the proof.
		if sig, err := base64.RawURLEncoding.DecodeString(headerValue(r, "Varlatch-Renewal-Proof-ML-DSA-65")); err == nil {
			call.Proof.SignatureMLDSA65 = sig
		}
	}
	return call, nil
}

// refuseExerciseOnly answers an exercise-only credential (ADR-0060) on a
// machine route as authenticate answers it on every operation but the
// exercise: 403, with its authorization.denied event. It is never revoked
// or looked up further.
func (s *Server) refuseExerciseOnly(r *http.Request, token string) error {
	p, err := s.opts.Auth.ExerciseOnlyBearer(r.Context(), token)
	if err != nil || p == nil {
		return err
	}
	if err := s.recordExerciseOnlyRefusal(r, p, machinePattern(r)); err != nil {
		return err
	}
	return domainerr.New("PERMISSION_DENIED", exerciseOnlyRefusal)
}

// machinePattern is a machine route's operation pattern, as the audit
// event of a refusal names it.
func machinePattern(r *http.Request) string {
	if r.Method == http.MethodDelete {
		return cancelRenewalPattern
	}
	return r.Method + " " + r.URL.Path
}

// operationIDMatches refuses a body or query operation id other than the
// proof's.
func operationIDMatches(call auth.MachineCall, operationID string) error {
	if call.Proof.OperationID != "" && call.Proof.OperationID != operationID {
		return validation("operation_id: must be the operation id the proof signs")
	}
	return nil
}

func validOperationID(id string) error {
	if n := len(id); n < 16 || n > 128 || strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		return validation("operation_id: must be 16 to 128 base64url characters")
	}
	return nil
}

// renewalError adds Retry-After to a cooldown or quota refusal.
func renewalError(err error) error {
	var refusal *auth.RenewalRefusal
	if errors.As(err, &refusal) && refusal.RetryAfter != 0 {
		seconds := max(int64(time.Until(time.UnixMicro(refusal.RetryAfter)).Seconds()), 1)
		return &headerError{headers: retryAfter(seconds), err: refusal.Domain()}
	}
	if errors.As(err, &refusal) {
		return refusal.Domain()
	}
	return err
}

func (s *Server) confirmURL(enrollmentID string) any {
	if s.opts.PublicURL == nil {
		return nil
	}
	u := *s.opts.PublicURL
	return strings.TrimRight(u.String(), "/") + "/me/renewal-enrollments/" + enrollmentID
}

func (s *Server) enrollmentJS(e auth.RenewalEnrollment) jsvalue.Object {
	if e.Status == auth.EnrollmentUnknown {
		return jsvalue.Object{{Key: "status", Value: e.Status}}
	}
	return jsvalue.Object{
		{Key: "id", Value: e.ID}, {Key: "credentialId", Value: e.CredentialID}, {Key: "status", Value: e.Status},
		{Key: "keyFingerprint", Value: auth.KeyFingerprint(e.PublicKey)}, {Key: "createdAt", Value: iso(e.CreatedAt)},
		{Key: "expiresAt", Value: iso(e.ExpiresAt)}, {Key: "chainId", Value: orNull(e.ChainID, id[string])},
		{Key: "confirmUrl", Value: s.confirmURL(e.ID)},
	}
}

func renewalStateJS(st auth.RenewalState) jsvalue.Object {
	out := jsvalue.Object{{Key: "status", Value: st.Status}}
	if st.Status == auth.RenewalUnknown {
		if st.CanAsk != nil {
			out = append(out, jsvalue.Member{Key: "canAsk", Value: *st.CanAsk})
		}
		return out
	}
	out = append(out,
		jsvalue.Member{Key: "id", Value: st.RequestID}, jsvalue.Member{Key: "requestedAt", Value: iso(st.RequestedAt)},
		jsvalue.Member{Key: "expiresAt", Value: iso(st.ExpiresAt)},
	)
	if st.EstimateExpiresAt != 0 {
		out = append(out, jsvalue.Member{Key: "estimateExpiresAt", Value: iso(st.EstimateExpiresAt)})
	}
	var rule any
	if st.Rule != "" {
		rule = st.Rule
	}
	out = append(out, jsvalue.Member{Key: "rule", Value: rule})
	if c := st.Credential; c != nil {
		out = append(out, jsvalue.Member{Key: "credential", Value: jsvalue.Object{
			{Key: "id", Value: c.ID}, {Key: "issuedAt", Value: iso(c.IssuedAt)}, {Key: "expiresAt", Value: iso(c.ExpiresAt)},
			{Key: "activated", Value: c.Activated}, {Key: "expired", Value: c.Expired},
		}})
	}
	return out
}

func renewalPageJS(p auth.RenewalPage) jsvalue.Object {
	var chainEndsAt any
	if p.ChainEndsAt != 0 {
		chainEndsAt = iso(p.ChainEndsAt)
	}
	return jsvalue.Object{
		{Key: "request", Value: renewalStateJS(p.State)}, {Key: "machine", Value: p.Machine},
		{Key: "client", Value: orNull(p.Client, id[string])}, {Key: "email", Value: orNull(p.Email, id[string])},
		{Key: "dashboardUrl", Value: orNull(p.DashboardURL, id[string])}, {Key: "sourceExpiresAt", Value: iso(p.SourceExpiresAt)},
		{Key: "requesterIp", Value: orNull(p.RequesterIP, id[string])},
		{Key: "requesterUserAgent", Value: orNull(p.RequesterUserAgent, id[string])},
		{Key: "quotedExpiresAt", Value: iso(p.QuotedExpiresAt)}, {Key: "settingsVersion", Value: p.SettingsVersion},
		{Key: "chainEndsAt", Value: chainEndsAt}, {Key: "shortensSource", Value: p.ShortensSource}, {Key: "addressChanged", Value: p.AddressChanged}, {Key: "capped", Value: p.Capped},
	}
}

func settingsJS(st auth.RenewalSettings) jsvalue.Object {
	return jsvalue.Object{
		{Key: "mode", Value: st.Mode}, {Key: "lengthSeconds", Value: st.LengthSeconds},
		{Key: "chainMaxAgeSeconds", Value: st.ChainMaxAgeSeconds}, {Key: "remembered", Value: st.Remembered},
		{Key: "rememberedPeriodSeconds", Value: st.RememberedPeriodSeconds}, {Key: "rememberedSessionSeconds", Value: st.RememberedSessionSeconds},
		{Key: "version", Value: st.Version},
	}
}

// CreateRenewalEnrollment is POST /v1/auth/renewal-enrollments.
func (o *operations) CreateRenewalEnrollment(ctx context.Context, _ api.CreateRenewalEnrollmentRequestObject) (api.CreateRenewalEnrollmentResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, auth.ProofEnrollmentCreate)
	if err != nil {
		return nil, err
	}
	var body struct {
		OperationID      string `json:"operation_id"`
		PublicKey        string `json:"public_key"`
		PublicKeyMLDSA65 string `json:"public_key_mldsa65"`
		MachineName      string `json:"machine_name"`
	}
	if err := machineBody(call.Proof.Body, &body); err != nil {
		return nil, err
	}
	if err := validOperationID(body.OperationID); err != nil {
		return nil, err
	}
	if err := operationIDMatches(call, body.OperationID); err != nil {
		return nil, err
	}
	e, created, err := o.s.opts.Auth.CreateEnrollment(ctx, call, auth.MachineKey{Ed25519: body.PublicKey, MLDSA65: body.PublicKeyMLDSA65}, body.MachineName)
	if err != nil {
		return nil, err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return reply{status: status, body: o.s.enrollmentJS(e)}, nil
}

// GetRenewalEnrollmentStatus is GET /v1/auth/renewal-enrollments.
func (o *operations) GetRenewalEnrollmentStatus(ctx context.Context, _ api.GetRenewalEnrollmentStatusRequestObject) (api.GetRenewalEnrollmentStatusResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, auth.ProofEnrollmentStatus)
	if err != nil {
		return nil, err
	}
	opID := rawOf(ctx).query.Get("operation_id")
	if err := validOperationID(opID); err != nil {
		return nil, err
	}
	if err := operationIDMatches(call, opID); err != nil {
		return nil, err
	}
	e, err := o.s.opts.Auth.EnrollmentStatus(ctx, call)
	if err != nil {
		return nil, err
	}
	return ok(o.s.enrollmentJS(e)), nil
}

// CancelRenewalEnrollment is POST /v1/auth/renewal-enrollments/cancel.
func (o *operations) CancelRenewalEnrollment(ctx context.Context, _ api.CancelRenewalEnrollmentRequestObject) (api.CancelRenewalEnrollmentResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, auth.ProofEnrollmentCancel)
	if err != nil {
		return nil, err
	}
	var body struct {
		OperationID string `json:"operation_id"`
	}
	if err := machineBody(call.Proof.Body, &body); err != nil {
		return nil, err
	}
	if err := validOperationID(body.OperationID); err != nil {
		return nil, err
	}
	if err := operationIDMatches(call, body.OperationID); err != nil {
		return nil, err
	}
	e, err := o.s.opts.Auth.CancelEnrollment(ctx, call)
	if err != nil {
		return nil, err
	}
	return ok(o.s.enrollmentJS(e)), nil
}

// CreateRenewal is POST /v1/auth/renewals.
func (o *operations) CreateRenewal(ctx context.Context, _ api.CreateRenewalRequestObject) (api.CreateRenewalResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, auth.ProofRenewalCreate)
	if err != nil {
		return nil, err
	}
	var body struct {
		OperationID   string `json:"operation_id"`
		CandidateHash string `json:"candidate_hash"`
	}
	if err := machineBody(call.Proof.Body, &body); err != nil {
		return nil, err
	}
	if err := validOperationID(body.OperationID); err != nil {
		return nil, err
	}
	if err := operationIDMatches(call, body.OperationID); err != nil {
		return nil, err
	}
	st, created, err := o.s.opts.Auth.CreateRenewal(ctx, call, body.CandidateHash)
	if err != nil {
		return nil, renewalError(err)
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return reply{status: status, body: renewalStateJS(st)}, nil
}

// GetRenewalStatus is GET /v1/auth/renewals.
func (o *operations) GetRenewalStatus(ctx context.Context, _ api.GetRenewalStatusRequestObject) (api.GetRenewalStatusResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, auth.ProofRenewalStatus)
	if err != nil {
		return nil, err
	}
	opID := rawOf(ctx).query.Get("operation_id")
	if err := validOperationID(opID); err != nil {
		return nil, err
	}
	if err := operationIDMatches(call, opID); err != nil {
		return nil, err
	}
	st, err := o.s.opts.Auth.RenewalStatus(ctx, call)
	if err != nil {
		return nil, err
	}
	return ok(renewalStateJS(st)), nil
}

// CancelRenewal is DELETE /v1/auth/renewals/{renewal}.
func (o *operations) CancelRenewal(ctx context.Context, req api.CancelRenewalRequestObject) (api.CancelRenewalResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, auth.ProofRenewalCancel)
	if err != nil {
		return nil, err
	}
	st, err := o.s.opts.Auth.CancelRenewal(ctx, call, req.Renewal)
	if err != nil {
		return nil, err
	}
	return ok(renewalStateJS(st)), nil
}

// EndRenewalChains is POST /v1/auth/renewal-chains/end: bearers only, no
// proof.
func (o *operations) EndRenewalChains(ctx context.Context, _ api.EndRenewalChainsRequestObject) (api.EndRenewalChainsResponseObject, error) {
	if err := o.renewalAvailable(); err != nil {
		return nil, err
	}
	call, err := o.machineCall(ctx, "")
	if err != nil {
		return nil, err
	}
	var body struct {
		Tokens []string `json:"tokens"`
	}
	if len(bytes.TrimSpace(call.Proof.Body)) > 0 {
		if err := machineBody(call.Proof.Body, &body); err != nil {
			return nil, err
		}
	}
	if len(body.Tokens) > 8 {
		return nil, validation("tokens: at most 8")
	}
	for _, t := range body.Tokens {
		if len(t) > 512 {
			return nil, validation("tokens: each at most 512 characters")
		}
	}
	answer, machine, err := o.s.opts.Auth.EndRenewalChains(ctx, append([]string{call.Token}, body.Tokens...), call.RequestID)
	if err != nil {
		return nil, err
	}
	out := jsvalue.Object{{Key: "status", Value: answer}}
	if machine != "" {
		out = append(out, jsvalue.Member{Key: "machineName", Value: machine})
	}
	return ok(out), nil
}

const renewalApproverRefusal = "Only the person signed in to the dashboard may decide this machine's renewal"

func pendingRenewalJS(r auth.PendingRenewal) any {
	return jsvalue.Object{
		{Key: "id", Value: r.ID}, {Key: "credentialId", Value: r.SourceCredentialID}, {Key: "machine", Value: r.Machine},
		{Key: "requestedAt", Value: iso(r.CreatedAt)}, {Key: "expiresAt", Value: iso(r.ExpiresAt)},
		{Key: "estimateExpiresAt", Value: iso(r.EstimateExpiresAt)}, {Key: "requesterIp", Value: orNull(r.RequesterIP, id[string])},
		{Key: "requesterUserAgent", Value: orNull(r.RequesterUserAgent, id[string])},
	}
}

const machinesRefusal = "Only the person signed in to the dashboard may see and change their machines"

// ListMyMachines is GET /v1/me/machines.
func (o *operations) ListMyMachines(ctx context.Context, _ api.ListMyMachinesRequestObject) (api.ListMyMachinesResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, machinesRefusal)
	if err != nil {
		return nil, err
	}
	machines, sessions, err := o.s.opts.Auth.ListMachines(ctx, identityID)
	if err != nil {
		return nil, err
	}
	settings, err := o.s.opts.Auth.RemoteRenewalSettings(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]any, 0, len(machines))
	for _, m := range machines {
		var rule, askUntil any = m.Rule, iso(m.AskUntil)
		if m.Rule == "" {
			rule = nil
		} else {
			askUntil = nil
		}
		var rememberRule any
		if m.RememberRule != "" {
			rememberRule = m.RememberRule
		}
		items = append(items, jsvalue.Object{
			{Key: "id", Value: m.ChainID}, {Key: "credentialId", Value: m.CredentialID}, {Key: "name", Value: m.Name},
			{Key: "named", Value: m.Named}, {Key: "system", Value: orNull(m.System, id[string])}, {Key: "state", Value: m.State},
			{Key: "enrolledAt", Value: iso(m.EnrolledAt)}, {Key: "lastUsedAt", Value: orNull(m.LastUsedAt, iso)},
			{Key: "sessionExpiresAt", Value: iso(m.SessionExpiresAt)}, {Key: "pickedUp", Value: m.PickedUp},
			{Key: "rule", Value: rule}, {Key: "askUntil", Value: askUntil},
			{Key: "remembered", Value: m.Remembered}, {Key: "rememberRule", Value: rememberRule}, {Key: "request", Value: orNull(m.Request, pendingRenewalJS)},
		})
	}
	others := make([]any, 0, len(sessions))
	for _, c := range sessions {
		others = append(others, jsvalue.Object{
			{Key: "credentialId", Value: c.CredentialID}, {Key: "name", Value: c.Name}, {Key: "system", Value: orNull(c.System, id[string])},
			{Key: "createdAt", Value: iso(c.CreatedAt)}, {Key: "lastUsedAt", Value: orNull(c.LastUsedAt, iso)},
			{Key: "expiresAt", Value: orNull(c.ExpiresAt, iso)},
		})
	}
	return ok(jsvalue.Object{{Key: "machines", Value: items}, {Key: "sessions", Value: others}, {Key: "remembering", Value: jsvalue.Object{
		{Key: "allowed", Value: settings.Remembered == auth.RemoteRenewalAllowed}, {Key: "periodSeconds", Value: settings.RememberedPeriodSeconds},
		{Key: "sessionSeconds", Value: settings.RememberedSessionSeconds},
	}}}), nil
}

// RenameMyMachine is PATCH /v1/me/machines/{machine}.
func (o *operations) RenameMyMachine(ctx context.Context, req api.RenameMyMachineRequestObject) (api.RenameMyMachineResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, machinesRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("name: Invalid input: expected string, received undefined")
	}
	if err := o.s.opts.Auth.RenameMachine(ctx, identityID, req.Machine, req.Body.Name, requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}

// StartRememberMyMachine is POST /v1/me/machines/{machine}/remember/options.
func (o *operations) StartRememberMyMachine(ctx context.Context, req api.StartRememberMyMachineRequestObject) (api.StartRememberMyMachineResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, machinesRefusal)
	if err != nil {
		return nil, err
	}
	options, err := o.s.opts.Auth.RememberChallenge(ctx, req.Machine, identityID, sessionID)
	if err != nil {
		return nil, err
	}
	pk, err := optionsJS(options)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: pk}}), nil
}

// RememberMyMachine is POST /v1/me/machines/{machine}/remember.
func (o *operations) RememberMyMachine(ctx context.Context, req api.RememberMyMachineRequestObject) (api.RememberMyMachineResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, machinesRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Assertion == nil {
		return nil, validation("assertion: Invalid input: expected record, received undefined")
	}
	if err := o.s.opts.Auth.RememberMachine(ctx, req.Machine, identityID, sessionID, rawAssertion(req.Body.Assertion), requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}

// ForgetMyMachine is DELETE /v1/me/machines/{machine}/remember.
func (o *operations) ForgetMyMachine(ctx context.Context, req api.ForgetMyMachineRequestObject) (api.ForgetMyMachineResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, machinesRefusal)
	if err != nil {
		return nil, err
	}
	if err := o.s.opts.Auth.ForgetMachine(ctx, req.Machine, identityID, requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}

// ListMyRenewals is GET /v1/me/renewals.
func (o *operations) ListMyRenewals(ctx context.Context, _ api.ListMyRenewalsRequestObject) (api.ListMyRenewalsResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	list, err := o.s.opts.Auth.ListPendingRenewals(ctx, identityID)
	if err != nil {
		return nil, err
	}
	items := make([]any, 0, len(list))
	for _, r := range list {
		items = append(items, pendingRenewalJS(r))
	}
	return ok(jsvalue.Object{{Key: "items", Value: items}}), nil
}

// GetMyRenewal is GET /v1/me/renewals/{renewal}.
func (o *operations) GetMyRenewal(ctx context.Context, req api.GetMyRenewalRequestObject) (api.GetMyRenewalResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	page, err := o.s.opts.Auth.GetRenewalPage(ctx, req.Renewal, identityID)
	if err != nil {
		return nil, err
	}
	return ok(renewalPageJS(page)), nil
}

// StartRenewalApproval is POST /v1/me/renewals/{renewal}/options.
func (o *operations) StartRenewalApproval(ctx context.Context, req api.StartRenewalApprovalRequestObject) (api.StartRenewalApprovalResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.QuotedExpiresAt.IsZero() || req.Body.SettingsVersion < 1 {
		return nil, validation("quotedExpiresAt and settingsVersion: the quote the page showed and its settings version")
	}
	options, err := o.s.opts.Auth.RenewalChallenge(ctx, req.Renewal, identityID, sessionID,
		req.Body.QuotedExpiresAt.UnixMicro(), int64(req.Body.SettingsVersion))
	if err != nil {
		return nil, err
	}
	pk, err := optionsJS(options)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: pk}}), nil
}

// ApproveRenewal is POST /v1/me/renewals/{renewal}/approve.
func (o *operations) ApproveRenewal(ctx context.Context, req api.ApproveRenewalRequestObject) (api.ApproveRenewalResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Assertion == nil {
		return nil, validation("assertion: Invalid input: expected record, received undefined")
	}
	page, err := o.s.opts.Auth.ApproveRenewal(ctx, req.Renewal, identityID, sessionID, rawAssertion(req.Body.Assertion), requestIDOf(httpRequestOf(ctx)))
	if err != nil {
		return nil, err
	}
	return ok(renewalPageJS(page)), nil
}

// chosenRenewals are the requests a body names, each with its row's quote.
func chosenRenewals(requests []api.ChosenRenewal) ([]auth.ChosenRenewal, error) {
	out := make([]auth.ChosenRenewal, 0, len(requests))
	for _, r := range requests {
		if r.Renewal == "" || r.QuotedExpiresAt.IsZero() || r.SettingsVersion < 1 {
			return nil, validation("requests: each needs renewal, and the quotedExpiresAt and settingsVersion its row showed")
		}
		out = append(out, auth.ChosenRenewal{ID: r.Renewal, QuotedExpiresAt: r.QuotedExpiresAt.UnixMicro(), SettingsVersion: int64(r.SettingsVersion)})
	}
	return out, nil
}

// StartSeveralRenewalApprovals is POST /v1/me/renewal-approvals/options.
func (o *operations) StartSeveralRenewalApprovals(ctx context.Context, req api.StartSeveralRenewalApprovalsRequestObject) (api.StartSeveralRenewalApprovalsResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("requests: Invalid input: expected array, received undefined")
	}
	chosen, err := chosenRenewals(req.Body.Requests)
	if err != nil {
		return nil, err
	}
	options, bound, err := o.s.opts.Auth.SeveralRenewalsChallenge(ctx, chosen, identityID, sessionID)
	if err != nil {
		return nil, err
	}
	pk, err := optionsJS(options)
	if err != nil {
		return nil, err
	}
	renewals := make([]any, len(bound))
	for i, id := range bound {
		renewals[i] = id
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: pk}, {Key: "renewals", Value: renewals}}), nil
}

// ApproveSeveralRenewals is POST /v1/me/renewal-approvals.
func (o *operations) ApproveSeveralRenewals(ctx context.Context, req api.ApproveSeveralRenewalsRequestObject) (api.ApproveSeveralRenewalsResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Assertion == nil {
		return nil, validation("assertion: Invalid input: expected record, received undefined")
	}
	chosen, err := chosenRenewals(req.Body.Requests)
	if err != nil {
		return nil, err
	}
	results, err := o.s.opts.Auth.ApproveSeveralRenewals(ctx, chosen, identityID, sessionID, rawAssertion(req.Body.Assertion), requestIDOf(httpRequestOf(ctx)))
	if err != nil {
		return nil, err
	}
	out := make([]any, len(results))
	for i, r := range results {
		out[i] = jsvalue.Object{{Key: "renewal", Value: r.ID}, {Key: "quoteStale", Value: r.QuoteStale}, {Key: "page", Value: renewalPageJS(r.Page)}}
	}
	return ok(jsvalue.Object{{Key: "results", Value: out}}), nil
}

// DenyRenewal is POST /v1/me/renewals/{renewal}/deny.
func (o *operations) DenyRenewal(ctx context.Context, req api.DenyRenewalRequestObject) (api.DenyRenewalResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	page, err := o.s.opts.Auth.DenyRenewal(ctx, req.Renewal, identityID, requestIDOf(httpRequestOf(ctx)))
	if err != nil {
		return nil, err
	}
	return ok(renewalPageJS(page)), nil
}

// GetMyRenewalEnrollment is GET /v1/me/renewal-enrollments/{enrollment}.
func (o *operations) GetMyRenewalEnrollment(ctx context.Context, req api.GetMyRenewalEnrollmentRequestObject) (api.GetMyRenewalEnrollmentResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	page, err := o.s.opts.Auth.GetEnrollmentPage(ctx, req.Enrollment, identityID)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{
		{Key: "enrollment", Value: o.s.enrollmentJS(page.Enrollment)}, {Key: "machine", Value: page.Machine},
		{Key: "nameTaken", Value: page.NameTaken}, {Key: "suggestedName", Value: page.SuggestedName},
		{Key: "client", Value: orNull(page.Client, id[string])}, {Key: "email", Value: orNull(page.Email, id[string])},
		{Key: "chainMaxAgeSeconds", Value: page.ChainMaxAgeSeconds}, {Key: "blocked", Value: page.Blocked},
		{Key: "canRemember", Value: page.CanRemember}, {Key: "remembered", Value: page.Remembered},
		{Key: "rememberedPeriodSeconds", Value: page.RememberedPeriodSeconds},
	}), nil
}

// StartRenewalEnrollmentConfirmation is POST
// /v1/me/renewal-enrollments/{enrollment}/options.
func (o *operations) StartRenewalEnrollmentConfirmation(ctx context.Context, req api.StartRenewalEnrollmentConfirmationRequestObject) (api.StartRenewalEnrollmentConfirmationResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	options, err := o.s.opts.Auth.EnrollmentChallenge(ctx, req.Enrollment, identityID, sessionID, req.Params.Remember != nil && *req.Params.Remember)
	if err != nil {
		return nil, err
	}
	pk, err := optionsJS(options)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: pk}}), nil
}

// ConfirmRenewalEnrollment is POST
// /v1/me/renewal-enrollments/{enrollment}/confirm.
func (o *operations) ConfirmRenewalEnrollment(ctx context.Context, req api.ConfirmRenewalEnrollmentRequestObject) (api.ConfirmRenewalEnrollmentResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, renewalApproverRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Assertion == nil {
		return nil, validation("assertion: Invalid input: expected record, received undefined")
	}
	e, err := o.s.opts.Auth.ConfirmEnrollment(ctx, req.Enrollment, identityID, sessionID, rawAssertion(req.Body.Assertion), req.Body.Name,
		req.Body.Remember != nil && *req.Body.Remember, requestIDOf(httpRequestOf(ctx)))
	if err != nil {
		return nil, err
	}
	return ok(o.s.enrollmentJS(e)), nil
}

// DisableMyCredentialRemoteRenewal is POST
// /v1/me/credentials/{credential}/remote-renewal/disable: any credential of
// the owner, the dashboard's or the machine's.
func (o *operations) DisableMyCredentialRemoteRenewal(ctx context.Context, req api.DisableMyCredentialRemoteRenewalRequestObject) (api.DisableMyCredentialRemoteRenewalResponseObject, error) {
	if err := o.s.opts.Auth.DisableRemoteRenewal(ctx, principalOf(ctx), req.Credential, requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}

// GetRemoteRenewalSettings is GET /v1/installation/remote-renewal.
func (o *operations) GetRemoteRenewalSettings(ctx context.Context, _ api.GetRemoteRenewalSettingsRequestObject) (api.GetRemoteRenewalSettingsResponseObject, error) {
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	st, err := o.s.opts.Auth.RemoteRenewalSettings(ctx)
	if err != nil {
		return nil, err
	}
	return ok(settingsJS(st)), nil
}

// ChangeRemoteRenewalSettings is PUT /v1/installation/remote-renewal.
func (o *operations) ChangeRemoteRenewalSettings(ctx context.Context, req api.ChangeRemoteRenewalSettingsRequestObject) (api.ChangeRemoteRenewalSettingsResponseObject, error) {
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("mode: Invalid input: expected string, received undefined")
	}
	var expected *int64
	if req.Body.ExpectedVersion != nil {
		v := int64(*req.Body.ExpectedVersion)
		expected = &v
	}
	var remembered auth.RememberedChange
	if v := req.Body.Remembered; v != nil {
		mode := string(*v)
		remembered.Mode = &mode
	}
	if v := req.Body.RememberedPeriodSeconds; v != nil {
		n := int64(*v)
		remembered.PeriodSeconds = &n
	}
	if v := req.Body.RememberedSessionSeconds; v != nil {
		n := int64(*v)
		remembered.SessionSeconds = &n
	}
	st, err := o.s.opts.Auth.ChangeRemoteRenewalSettings(ctx, principalOf(ctx), string(req.Body.Mode), int64(req.Body.LengthSeconds),
		int64(req.Body.ChainMaxAgeSeconds), remembered, expected, requestIDOf(httpRequestOf(ctx)))
	if err != nil {
		return nil, err
	}
	return ok(settingsJS(st)), nil
}
