// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// sessionUsage is `varlatch session`'s help, and its entries in the whole
// usage (after logout's). Only the Go CLI has the group (ADR-0074).
const sessionUsage = `Usage:
  varlatch session renew --remote [--server <url>] [--wait [--timeout <s>]] [--json]
               (asks another signed-in device to approve a renewed session for this machine, or resumes the
                request already sent: approve it on the request page it prints. --wait waits for the answer, up
                to 10 minutes from the request, or --timeout seconds (exit 75 while it is pending). In assisted
                mode a new request returns at once. Needs remote-renewal enable first)
  varlatch session renew --remote --cancel [--server <url>] [--json]
               (cancels the outstanding request: exits 81 once cancelled, 0 with outcome "none" when no request
                is outstanding, 0 with outcome "approved" when the approval came first)
  varlatch session remote-renewal enable [--server <url>] [--no-wait | --timeout <s>] [--json]
               (enrolls this machine's session for remote renewal: confirm it with a passkey on the page it
                prints. Assisted mode does not wait: run it again after the person confirmed. Only for a session signed in at this machine in the browser or with a device code)
  varlatch session remote-renewal disable [--server <url>]
                                                       # no more remote renewal requests for this machine's session
  varlatch session cleanup [--json]
               (retries ending this machine's earlier remote renewal chains, for every server. logout --forget-chain
                instead removes a server's session and chain here without contacting the server: they stay live until
                they expire or are ended from the dashboard)
  varlatch session protection enable [--json]
               (Macs with a Secure Enclave: seals the sign-ins stored here with a key that never leaves this Mac, so a
                copy of the files is useless elsewhere. Programs running as you are not kept out. No prompts)
  varlatch session protection disable [--json]         # stores them in plain text again, for example before a downgrade
  varlatch session protection reset [--force] [--json]
               (removes the sign-ins this Mac cannot open, for example after moving to a new Mac; then sign in again)`

// The exit statuses of `session renew --remote` and `remote-renewal
// enable` (ADR-0074 Decision 9: they tell the outcomes apart). 0, 69 and
// 75 keep their meanings; 77 is a denial.
const (
	ExitRenewalRefused   = 79 // refused, capped, not enrolled, or this machine must sign in again
	ExitRenewalExpired   = 80 // nobody answered before the request or enrollment expired
	ExitRenewalCancelled = 81 // cancelled, here or on the dashboard
)

// renewWaitLimit is how long --wait waits, from the request's first send.
const renewWaitLimit = 10 * time.Minute

// sessionPoll is the first wait between two status reads; it doubles up to
// sessionPollMax (variables for tests).
var (
	sessionPoll    = 2 * time.Second
	sessionPollMax = 15 * time.Second
)

// sessionGroup is `varlatch session`.
func sessionGroup(r *Run) error {
	if run := clientctx.AgentRunOf(r.Env); run != "" {
		return Fail("varlatch session: not inside agent-safe run "+run+": a session is the person's, "+
			"at this machine. Nothing was read or sent.", ExitConfig)
	}
	if len(r.Args) == 0 {
		return UsageOnly(sessionUsage)
	}
	sub, args := r.Args[0], r.Args[1:]
	switch sub {
	case "renew":
		return r.sessionRenew(args)
	case "remote-renewal":
		if len(args) == 0 {
			return UsageOnly(sessionUsage)
		}
		switch args[0] {
		case "enable":
			return r.remoteRenewalEnable(args[1:])
		case "disable":
			return r.remoteRenewalDisable(args[1:])
		}
		return UsageErrorWithUsage("varlatch session remote-renewal: unknown subcommand "+shownArgument(args[0]), "\n"+sessionUsage)
	case "cleanup":
		return r.sessionCleanup(args)
	case "protection":
		return r.sessionProtection(args)
	}
	return UsageErrorWithUsage("varlatch session: unknown subcommand "+shownArgument(sub), "\n"+sessionUsage)
}

// sessionServer resolves --server like every other command; with one
// stored server it is optional (Decision 9).
func (r *Run) sessionServer(command, flag string) (string, error) {
	cwd, err := Cwd()
	if err != nil {
		return "", err
	}
	resolved, err := clientctx.ResolveServer(cwd, flag, r.Env)
	if err != nil {
		if _, isContext := clientctx.IsContextError(err); !isContext {
			return "", err
		}
		resolved = nil
	}
	if resolved == nil {
		stored, err := clientctx.StoredServers(r.Env)
		if err != nil {
			return "", err
		}
		if len(stored) == 1 {
			return stored[0], nil
		}
		if len(stored) > 1 {
			return "", UsageErrorWithUsage("varlatch "+command+": credentials are stored for "+shownServers(stored)+"; pass --server <url>", "\n"+sessionUsage)
		}
		return "", UsageErrorWithUsage("varlatch "+command+": no server; pass --server <url>, set VARLATCH_SERVER, or run inside a varlatch repository", "\n"+sessionUsage)
	}
	server, err := serverString(resolved.Server)
	if err != nil {
		return "", err
	}
	return clientctx.StoredServerKey(server), nil
}

// sessionRenew is `varlatch session renew --remote [--server <url>]
// [--wait] [--cancel] [--json]` (Decision 5 and 9): the pending chain ends
// first, then the outstanding request resumes, or a new one starts.
func (r *Run) sessionRenew(args []string) error {
	parsed, err := strictOptions("session renew", args, OptionSpec{Values: []string{"--server", "--timeout"}, Booleans: []string{"--remote", "--wait", "--cancel", "--json"}}, sessionUsage)
	if err != nil {
		return err
	}
	if !parsed.Has("--remote") {
		return UsageErrorWithUsage("varlatch session renew: only --remote is supported; to renew at this machine, run varlatch login", "\n"+sessionUsage)
	}
	if parsed.Has("--cancel") && parsed.Has("--wait") {
		return UsageErrorWithUsage("varlatch session renew: --cancel does not wait; pass --cancel or --wait, not both", "\n"+sessionUsage)
	}
	timeout, err := waitTimeout("session renew", parsed)
	if err != nil {
		return err
	}
	if timeout > 0 && !parsed.Has("--wait") {
		return UsageErrorWithUsage("varlatch session renew: --timeout is for --wait", "\n"+sessionUsage)
	}
	if r.Getenv("VARLATCH_TOKEN") != "" {
		return Fail("varlatch session renew: VARLATCH_TOKEN is set: remote renewal renews the stored session only. Nothing was sent.", ExitFailure)
	}
	flag, _ := parsed.Value("--server")
	server, err := r.sessionServer("session renew", flag)
	if err != nil {
		return err
	}
	asJSON := parsed.Has("--json")
	m := r.renewalMachine(server)
	ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
	ends, err := m.RetryChainEnds(ctx)
	cancel()
	if err != nil {
		return err
	}
	for _, e := range ends {
		r.sayChainEnd(server, e, "")
	}
	ctx, cancel = context.WithTimeout(context.Background(), renewalContactTimeout)
	var res remoterenewal.Result
	started := false
	switch outstanding, oerr := m.Outstanding(); {
	case oerr != nil:
		err = oerr
	case parsed.Has("--cancel"):
		if outstanding == nil {
			cancel()
			return r.noRenewalToCancel(server, asJSON)
		}
		res, err = m.Cancel(ctx)
		if err == nil && res.Outcome == remoterenewal.OutcomeNone {
			// Another process ended the request first.
			res = r.staleResult(m, res)
			if res.Outcome == remoterenewal.OutcomeNone {
				cancel()
				return r.noRenewalToCancel(server, asJSON)
			}
		}
	case outstanding != nil:
		res, err = m.Resume(ctx)
	default:
		started = true
		res, err = m.Start(ctx)
	}
	cancel()
	if errors.Is(err, remoterenewal.ErrDisabled) {
		return r.renewDone(server, asJSON, remoterenewal.Result{Outcome: remoterenewal.OutcomeRefused, Rule: remoterenewal.RuleDisabled},
			"Remote renewal was turned off for this machine's session on "+shownServer(server)+"; sign in again, then turn it on. Nothing was sent.", ExitRenewalRefused)
	}
	if refusal := startRefusal(err); refusal != "" {
		return r.renewDone(server, asJSON, remoterenewal.Result{Outcome: refusal}, startRefusalText(server, err), ExitRenewalRefused)
	}
	if err != nil {
		return err
	}
	if parsed.Has("--wait") && res.Outcome == remoterenewal.OutcomePending || res.Outcome == remoterenewal.OutcomeUnreachable && parsed.Has("--wait") {
		if r.Assisted.On && timeout == 0 {
			// A coding agent shows what it read only once the command ends:
			// the link comes back at once, and a later --wait is short.
			timeout = assistedWait
			if started && res.Outcome == remoterenewal.OutcomePending {
				return r.renewResult(server, asJSON, res, true)
			}
		}
		_ = r.warn(pendingText(server, res) + " Waiting for the answer…")
		res, err = r.waitRenewal(m, timeout)
		if err != nil {
			return err
		}
	}
	switch res.Outcome {
	case remoterenewal.OutcomeRefused, remoterenewal.OutcomeCapped, remoterenewal.OutcomeSignInAgain:
		// Whether asking again can help, for status --json: the desktop
		// apps offer Ask on phone by it.
		r.checkCanAsk(server)
	}
	return r.renewResult(server, asJSON, res, parsed.Has("--wait"))
}

// assistedWait is how long a coding agent's --wait waits for a request that
// was already sent.
const assistedWait = 60 * time.Second

// waitTimeout is --timeout: 1 to 600 seconds, 0 when it is not given.
func waitTimeout(command string, parsed *ParsedOptions) (time.Duration, error) {
	given, ok := parsed.Value("--timeout")
	if !ok {
		return 0, nil
	}
	seconds, err := strconv.Atoi(given)
	if err != nil || seconds < 1 || seconds > 600 {
		return 0, UsageErrorWithUsage("varlatch "+command+": --timeout is a number of seconds, 1 to 600", "\n"+sessionUsage)
	}
	return time.Duration(seconds) * time.Second, nil
}

// waitRenewal polls until the request is answered or --wait's limit,
// counted from the request's first send, passes, or timeout if that is given
// and sooner.
func (r *Run) waitRenewal(m *remoterenewal.Machine, timeout time.Duration) (remoterenewal.Result, error) {
	deadline := time.Now().Add(renewWaitLimit)
	if out, err := m.Outstanding(); err == nil && out != nil {
		if first, err := time.Parse(time.RFC3339Nano, out.FirstSentAt); err == nil {
			deadline = first.Add(renewWaitLimit)
		}
	}
	if sooner := time.Now().Add(timeout); timeout > 0 && sooner.Before(deadline) {
		deadline = sooner
	}
	wait := sessionPoll
	var last remoterenewal.Result
	for {
		left := time.Until(deadline)
		if left <= 0 {
			if last.Outcome == "" {
				last.Outcome = remoterenewal.OutcomePending
			}
			return last, nil
		}
		time.Sleep(min(wait, left))
		ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
		res, err := m.Resume(ctx)
		cancel()
		if err != nil {
			return res, err
		}
		if res.Stale || res.Outcome == remoterenewal.OutcomeNone {
			// Another process finished the request (a cancel, here or in
			// a desktop app, clears the journal): read where it ended.
			res = r.staleResult(m, res)
		}
		last = res
		if !res.Kept() {
			return res, nil
		}
		wait = min(wait*2, sessionPollMax)
	}
}

// staleResult is what another process left: approved when the store holds
// a renewal installed meanwhile, else the journal's last outcome.
func (r *Run) staleResult(m *remoterenewal.Machine, res remoterenewal.Result) remoterenewal.Result {
	out, err := m.Outstanding()
	if err == nil && out != nil {
		return remoterenewal.Result{Outcome: remoterenewal.OutcomePending, RequestID: out.RequestID, RequestedAt: out.RequestedAt, ExpiresAt: out.ExpiresAt}
	}
	entry, err := clientctx.LoadEntry(m.Server, r.Env)
	if err != nil || entry == nil {
		return res
	}
	st, err := remoterenewal.ReadStatus(r.Env, m.Server, entry)
	if err != nil || st.LastOutcome == "" {
		return res
	}
	return remoterenewal.Result{Outcome: st.LastOutcome, RetryAfter: st.RetryAfter}
}

// noRenewalOutcome is --cancel's outcome when no request is outstanding.
const noRenewalOutcome = "none"

// noRenewalToCancel is --cancel with nothing outstanding: nothing to do,
// so 0 (as session cleanup with nothing to clean up), told apart by the
// outcome "none".
func (r *Run) noRenewalToCancel(server string, asJSON bool) error {
	return r.renewDone(server, asJSON, remoterenewal.Result{Outcome: noRenewalOutcome},
		"No remote renewal request is outstanding for "+shownServer(server)+": nothing to cancel.", ExitOK)
}

// startRefusal is the outcome of a request Start refused before sending.
func startRefusal(err error) string {
	switch {
	case errors.Is(err, remoterenewal.ErrNotEnrolled):
		return "not-enrolled"
	case errors.Is(err, remoterenewal.ErrEnrollmentUnconfirmed):
		return "enrollment-unconfirmed"
	case errors.Is(err, remoterenewal.ErrChainEndPending):
		return "chain-end-pending"
	case errors.Is(err, remoterenewal.ErrNotSignedIn):
		return "not-signed-in"
	}
	return ""
}

func startRefusalText(server string, err error) string {
	shown := shownServer(server)
	switch {
	case errors.Is(err, remoterenewal.ErrNotEnrolled):
		return "This machine is not enrolled for remote renewal on " + shown + ": run varlatch session remote-renewal enable first. Nothing was sent."
	case errors.Is(err, remoterenewal.ErrEnrollmentUnconfirmed):
		return "This machine's enrollment on " + shown + " is not confirmed yet: confirm it with a passkey, or run varlatch session remote-renewal enable again. Nothing was sent."
	case errors.Is(err, remoterenewal.ErrChainEndPending):
		return "An earlier remote renewal chain on " + shown + " is still being ended: run varlatch session cleanup. Nothing was sent."
	}
	return "No stored credential for " + shown + ": sign in with varlatch login. Nothing was sent."
}

// pendingText is where a pending request is approved.
func pendingText(server string, res remoterenewal.Result) string {
	text := "Approve the renewal on another signed-in device: " + renewalPageURL(server, res.RequestID)
	if res.ExpiresAt != "" {
		text += " (the request expires " + templateTime(res.ExpiresAt) + ")"
	}
	return text + "."
}

// renewResult prints a renew's result and exits with its status.
func (r *Run) renewResult(server string, asJSON bool, res remoterenewal.Result, waited bool) error {
	shown := shownServer(server)
	if res.Outcome == remoterenewal.OutcomePending {
		r.next = &nextStep{who: humanDoes, do: renewApprovalText, url: renewalPageURL(server, res.RequestID), expiresAt: res.ExpiresAt}
	}
	switch res.Outcome {
	case remoterenewal.OutcomeApproved:
		return r.renewDone(server, asJSON, res, "Renewed session for "+shown+" stored"+untilText(res.CredentialExpiresAt)+".", ExitOK)
	case remoterenewal.OutcomePending:
		if waited {
			return r.renewDone(server, asJSON, res, "The renewal request for "+shown+" is still waiting for approval; run the command again to keep waiting. "+pendingText(server, res)+r.agentNote(renewApprovalText), ExitTempfail)
		}
		return r.renewDone(server, asJSON, res, pendingText(server, res)+r.agentNote(renewApprovalText), ExitOK)
	case remoterenewal.OutcomeDenied:
		return r.renewDone(server, asJSON, res, "The renewal request for "+shown+" was denied.", ExitDenied)
	case remoterenewal.OutcomeExpired:
		return r.renewDone(server, asJSON, res, "The renewal request for "+shown+" expired before anyone answered it.", ExitRenewalExpired)
	case remoterenewal.OutcomeCancelled:
		return r.renewDone(server, asJSON, res, "The renewal request for "+shown+" was cancelled.", ExitRenewalCancelled)
	case remoterenewal.OutcomeRefused, remoterenewal.OutcomeCapped:
		text := "The server refused the renewal request for " + shown + ruleText(res.Rule)
		if res.RetryAfter != "" {
			text += "; ask again after " + templateTime(res.RetryAfter)
		}
		return r.renewDone(server, asJSON, res, text+".", ExitRenewalRefused)
	case remoterenewal.OutcomeLapsed:
		return r.renewDone(server, asJSON, res, "The approved session for "+shown+" expired before this machine used it; sign in at this machine again.", ExitRenewalRefused)
	case remoterenewal.OutcomeChainEnded:
		return r.renewDone(server, asJSON, res, "This machine's session for "+shown+" was ended; sign in at this machine again.", ExitRenewalRefused)
	case remoterenewal.OutcomeSignInAgain:
		return r.renewDone(server, asJSON, res, "This machine's session for "+shown+" can no longer be renewed remotely; sign in at this machine again.", ExitRenewalRefused)
	case remoterenewal.OutcomeReplaced:
		return r.renewDone(server, asJSON, res, "The renewal for "+shown+" was approved after this machine signed in again or out; its chain is being ended.", ExitRenewalRefused)
	case remoterenewal.OutcomeUnreachable:
		return r.renewDone(server, asJSON, res, shown+" cannot be reached ("+errText(res.Err)+"); the request is kept: run the command again.", ExitUnavailable)
	case remoterenewal.OutcomeBadProof:
		return r.renewDone(server, asJSON, res, "The server did not accept this machine's proof ("+errText(res.Err)+"); check this machine's clock. The request is kept.", ExitFailure)
	case "":
		return r.renewDone(server, asJSON, res, "Another varlatch process is handling the renewal request for "+shown+"; run the command again.", ExitTempfail)
	}
	return r.renewDone(server, asJSON, res, "The renewal request for "+shown+" failed ("+errText(res.Err)+"); the request is kept: run the command again.", ExitFailure)
}

// agentNote is a line for the coding agent, in assisted mode.
func (r *Run) agentNote(text string) string {
	if !r.Assisted.On {
		return ""
	}
	return "\nCoding agent: " + text
}

// renewDone prints the result: with --json one document on stdout, else
// the text (on stdout for success, on stderr otherwise).
func (r *Run) renewDone(server string, asJSON bool, res remoterenewal.Result, text string, code int) error {
	if asJSON {
		var url any
		if res.RequestID != "" {
			url = renewalPageURL(server, res.RequestID)
		}
		doc := jsjson.Object{
			{Key: "version", Value: float64(1)},
			{Key: "server", Value: clientctx.DisplayServerValue(server)},
			{Key: "outcome", Value: res.Outcome},
			{Key: "requestId", Value: nullIfEmpty(res.RequestID)},
			{Key: "url", Value: url},
			{Key: "expiresAt", Value: nullIfEmpty(res.ExpiresAt)},
			{Key: "credentialExpiresAt", Value: nullIfEmpty(res.CredentialExpiresAt)},
			{Key: "rule", Value: nullIfEmpty(res.Rule)},
			{Key: "retryAfter", Value: nullIfEmpty(res.RetryAfter)},
			{Key: "message", Value: text},
			{Key: "next", Value: r.next.document()},
		}
		if err := r.printJSON(doc); err != nil {
			return err
		}
		if code == ExitOK {
			return nil
		}
		return ExitWith(code)
	}
	if code == ExitOK {
		return r.println(text)
	}
	return Fail(text, code)
}

// remoteRenewalEnable is `varlatch session remote-renewal enable
// [--server <url>] [--no-wait] [--json]` (Decision 1).
func (r *Run) remoteRenewalEnable(args []string) error {
	parsed, err := strictOptions("session remote-renewal enable", args, OptionSpec{Values: []string{"--server", "--timeout"}, Booleans: []string{"--no-wait", "--json"}}, sessionUsage)
	if err != nil {
		return err
	}
	timeout, err := waitTimeout("session remote-renewal enable", parsed)
	if err != nil {
		return err
	}
	if timeout > 0 && parsed.Has("--no-wait") {
		return UsageErrorWithUsage("varlatch session remote-renewal enable: pass --no-wait or --timeout, not both", "\n"+sessionUsage)
	}
	if r.Getenv("VARLATCH_TOKEN") != "" {
		return Fail("varlatch session remote-renewal enable: VARLATCH_TOKEN is set: remote renewal enrolls the stored session only. Nothing was sent.", ExitFailure)
	}
	flag, _ := parsed.Value("--server")
	server, err := r.sessionServer("session remote-renewal enable", flag)
	if err != nil {
		return err
	}
	asJSON := parsed.Has("--json")
	m := r.renewalMachine(server)
	ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
	ends, err := m.RetryChainEnds(ctx)
	cancel()
	if err != nil {
		return err
	}
	for _, e := range ends {
		r.sayChainEnd(server, e, "")
	}
	ctx, cancel = context.WithTimeout(context.Background(), renewalContactTimeout)
	res, err := m.Enable(ctx)
	cancel()
	var refusal *remoterenewal.EnableRefusal
	if errors.As(err, &refusal) {
		code := ExitRenewalRefused
		res := remoterenewal.EnrollResult{Status: refusal.Reason}
		switch refusal.Reason {
		case remoterenewal.RefuseAlreadyEnrolled:
			code = ExitOK
		case remoterenewal.RefuseDisabled:
			// The server's own refusal shape: refused, rule disabled.
			res = remoterenewal.EnrollResult{Status: remoterenewal.EnrollmentRefused, Rule: remoterenewal.RuleDisabled}
		}
		return r.enrollDone(server, asJSON, res, refusal.Message, code)
	}
	if err != nil {
		return err
	}
	// A coding agent gets the link at once, and runs the command again.
	waits := !parsed.Has("--no-wait") && (!r.Assisted.On || timeout > 0)
	if res.Status == remoterenewal.EnrollmentPending && waits {
		_ = r.warn(confirmText(res) + " Waiting for the confirmation…")
		res, err = r.waitEnrollment(m, res, timeout)
		if err != nil {
			return err
		}
	}
	if res.Status == remoterenewal.EnrollmentPending {
		r.next = &nextStep{
			who: humanDoes, do: enrollConfirmText, url: res.ConfirmURL, expiresAt: res.ExpiresAt,
			run: r.cliName() + " session remote-renewal enable --json" + atServer(server),
		}
	}
	return r.enrollResult(server, asJSON, res, waits)
}

// enrollConfirmText is what an agent does with an enrollment's link.
const enrollConfirmText = "Give the person this link, and stop until they say they confirmed it with their passkey. Then run the same command again."

func confirmText(res remoterenewal.EnrollResult) string {
	text := "Confirm remote renewal for this machine with a passkey: " + res.ConfirmURL
	if res.ExpiresAt != "" {
		text += " (expires " + templateTime(res.ExpiresAt) + ")"
	}
	return text + "."
}

// waitEnrollment polls the staged enrollment until it is settled or
// expires, or for timeout if that is given and sooner.
func (r *Run) waitEnrollment(m *remoterenewal.Machine, res remoterenewal.EnrollResult, timeout time.Duration) (remoterenewal.EnrollResult, error) {
	deadline := time.Now().Add(renewWaitLimit)
	if at, err := time.Parse(time.RFC3339Nano, res.ExpiresAt); err == nil {
		deadline = at.Add(5 * time.Second)
	}
	if sooner := time.Now().Add(timeout); timeout > 0 && sooner.Before(deadline) {
		deadline = sooner
	}
	wait := sessionPoll
	last := res
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return last, nil
		}
		time.Sleep(min(wait, left))
		ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
		next, err := m.PollEnrollment(ctx)
		cancel()
		if err != nil {
			return next, err
		}
		if next.ConfirmURL == "" {
			next.ConfirmURL = last.ConfirmURL
		}
		last = next
		switch next.Status {
		case remoterenewal.EnrollmentPending, remoterenewal.OutcomeUnreachable, remoterenewal.OutcomeBadProof, remoterenewal.OutcomeError:
			wait = min(wait*2, sessionPollMax)
			continue
		}
		return next, nil
	}
}

func (r *Run) enrollResult(server string, asJSON bool, res remoterenewal.EnrollResult, waited bool) error {
	shown := shownServer(server)
	switch res.Status {
	case remoterenewal.EnrollmentConfirmed:
		return r.enrollDone(server, asJSON, res, "Remote renewal is on for this machine's session on "+shown+".", ExitOK)
	case remoterenewal.EnrollmentPending:
		code := ExitOK
		if waited {
			code = ExitTempfail
		}
		return r.enrollDone(server, asJSON, res, confirmText(res)+r.agentNote(enrollConfirmText), code)
	case remoterenewal.EnrollmentCancelled:
		return r.enrollDone(server, asJSON, res, "The enrollment on "+shown+" was cancelled; nothing is enrolled.", ExitRenewalCancelled)
	case remoterenewal.EnrollmentExpired:
		return r.enrollDone(server, asJSON, res, "The enrollment on "+shown+" expired before it was confirmed; run the command again.", ExitRenewalExpired)
	case remoterenewal.EnrollmentNone:
		return r.enrollDone(server, asJSON, res, "No enrollment is staged for "+shown+" any more; run the command again.", ExitFailure)
	case remoterenewal.EnrollmentRefused:
		return r.enrollDone(server, asJSON, res, "The server refused to enroll this machine on "+shown+ruleText(res.Rule)+errSuffix(res.Err)+".", ExitRenewalRefused)
	case remoterenewal.OutcomeUnreachable:
		return r.enrollDone(server, asJSON, res, shown+" cannot be reached ("+errText(res.Err)+"); the enrollment is kept: run the command again.", ExitUnavailable)
	case remoterenewal.OutcomeBadProof:
		return r.enrollDone(server, asJSON, res, "The server did not accept this machine's proof ("+errText(res.Err)+"); check this machine's clock.", ExitFailure)
	}
	return r.enrollDone(server, asJSON, res, "The enrollment on "+shown+" failed ("+errText(res.Err)+").", ExitFailure)
}

// errSuffix is a refusal's reason when it has no rule.
func errSuffix(err error) string {
	var ce *remoterenewal.CallError
	if errors.As(err, &ce) && ce.Rule == "" {
		return " (" + errText(err) + ")"
	}
	return ""
}

func (r *Run) enrollDone(server string, asJSON bool, res remoterenewal.EnrollResult, text string, code int) error {
	if asJSON {
		var url any
		if res.ConfirmURL != "" && res.Status == remoterenewal.EnrollmentPending {
			url = res.ConfirmURL
		}
		doc := jsjson.Object{
			{Key: "version", Value: float64(1)},
			{Key: "server", Value: clientctx.DisplayServerValue(server)},
			{Key: "status", Value: res.Status},
			{Key: "url", Value: url},
			{Key: "expiresAt", Value: nullIfEmpty(res.ExpiresAt)},
			{Key: "rule", Value: nullIfEmpty(res.Rule)},
			{Key: "message", Value: text},
			{Key: "next", Value: r.next.document()},
		}
		if err := r.printJSON(doc); err != nil {
			return err
		}
		if code == ExitOK {
			return nil
		}
		return ExitWith(code)
	}
	if code == ExitOK {
		return r.println(text)
	}
	return Fail(text, code)
}

// remoteRenewalDisable is `varlatch session remote-renewal disable
// [--server <url>]` (Decision 1): the server stops taking requests for the
// session's chain and closes the pending ones. The key stays, so the
// machine can still read a status, install an approved renewal and end the
// chain.
func (r *Run) remoteRenewalDisable(args []string) error {
	parsed, err := strictOptions("session remote-renewal disable", args, OptionSpec{Values: []string{"--server"}}, sessionUsage)
	if err != nil {
		return err
	}
	flag, _ := parsed.Value("--server")
	server, err := r.sessionServer("session remote-renewal disable", flag)
	if err != nil {
		return err
	}
	r.beforeContact(server)
	entry, err := clientctx.LoadCredential(server, r.Env)
	if err != nil {
		return err
	}
	token := clientctx.EntryToken(entry)
	id := ""
	if o, ok := entry.(jsjson.Object); ok {
		id, _ = o.Value("credentialId").(string)
	}
	if token == "" || id == "" {
		return Fail("No stored credential with a credential id for "+shownServer(server)+": nothing to disable.", ExitFailure)
	}
	r.holdSecret(token)
	ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
	defer cancel()
	m := r.renewalMachine(server)
	if err := m.API.DisableChain(ctx, token, id); err != nil {
		switch {
		case remoterenewal.IsKind(err, remoterenewal.KindTooOld):
			return Fail(shownServer(server)+" does not support remote renewal: it is older than this CLI.", ExitFailure)
		case remoterenewal.IsKind(err, remoterenewal.KindUnreachable):
			return Fail(shownServer(server)+" cannot be reached ("+errText(err)+"); remote renewal is unchanged.", ExitUnavailable)
		case remoterenewal.IsKind(err, remoterenewal.KindGeneric):
			return Fail("The stored credential for "+shownServer(server)+" was not accepted; sign in again.", ExitDenied)
		}
		return Fail("Remote renewal could not be turned off for "+shownServer(server)+" ("+errText(err)+").", ExitFailure)
	}
	// Recorded here, so status --json says disabled and enable and renew
	// refuse without asking the server.
	if _, err := m.MarkDisabled(id); err != nil {
		return Fail("Remote renewal was turned off on "+shownServer(server)+", but this machine could not record it ("+errText(err)+
			"); running varlatch session remote-renewal disable again is safe.", ExitFailure)
	}
	return r.println("Remote renewal is off for this machine's session on " + shownServer(server) + "; pending requests are closed.")
}

// sessionCleanup is `varlatch session cleanup [--json]` (Decision 10):
// every server's pending chain ends are retried, servers without a store
// entry included, then one resume pass for each server with a renewal
// outstanding.
func (r *Run) sessionCleanup(args []string) error {
	parsed, err := strictOptions("session cleanup", args, OptionSpec{Booleans: []string{"--json"}}, sessionUsage)
	if err != nil {
		return err
	}
	servers, err := remoterenewal.Servers(r.Env)
	if err != nil {
		return err
	}
	asJSON := parsed.Has("--json")
	report := []any{}
	left := 0
	for _, server := range servers {
		m := r.renewalMachine(server)
		ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
		ends, res, err := m.Contact(ctx)
		cancel()
		if err != nil {
			return err
		}
		answers := []any{}
		for _, e := range ends {
			answer := e.Answer
			if answer == "" {
				answer = "not-ended"
				left++
				if remoterenewal.IsKind(e.Err, remoterenewal.KindTooOld) {
					answer = "too-old"
				}
			} else if answer == remoterenewal.EndNotTip {
				left++
			}
			answers = append(answers, jsjson.Object{
				{Key: "answer", Value: answer},
				{Key: "liveUntil", Value: nullIfEmpty(e.LastExpiry)},
			})
			if !asJSON {
				r.sayCleanup(server, e)
			}
		}
		if !asJSON {
			r.sayResumed(server, res)
		}
		report = append(report, jsjson.Object{
			{Key: "server", Value: clientctx.DisplayServerValue(server)},
			{Key: "chainEnds", Value: answers},
			{Key: "renewal", Value: nullIfEmpty(res.Outcome)},
		})
	}
	if asJSON {
		if err := r.printJSON(jsjson.Object{{Key: "version", Value: float64(1)}, {Key: "servers", Value: report}}); err != nil {
			return err
		}
	} else if len(servers) == 0 {
		if err := r.println("Nothing to clean up: no remote renewal state on this machine."); err != nil {
			return err
		}
	}
	if left > 0 {
		return ExitWith(ExitUnavailable)
	}
	return nil
}

// sayCleanup says one chain end's outcome on stdout (ended) or stderr.
func (r *Run) sayCleanup(server string, e remoterenewal.EndResult) {
	switch e.Answer {
	case remoterenewal.EndEnded:
		_ = r.println(shownServer(server) + ": earlier session and its remote renewals ended.")
	case remoterenewal.Dropped:
		_ = r.println(shownServer(server) + ": an earlier sign-out or sign-in did not take effect; its chain stays with the stored session.")
	default:
		r.sayChainEnd(server, e, "")
	}
}
