// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Remote renewal (ADR-0074) as the commands use it: the machine of a
// server, the step every command that contacts a server takes first, the
// one replacement routine of every sign-in, and the chain end messages.

// renewalMachine is server's remote renewal machine side.
func (r *Run) renewalMachine(server string) *remoterenewal.Machine {
	return &remoterenewal.Machine{
		Env:    r.Env,
		Server: clientctx.StoredServerKey(server),
		API: &remoterenewal.HTTPServer{Client: func(bearer string) *apiclient.Client {
			if bearer != "" {
				r.holdSecret(bearer)
			}
			return r.plainClient(server, bearer)
		}},
	}
}

// renewalContactTimeout bounds the step before a command: the command
// goes on with the store's entry when the server is slow.
const renewalContactTimeout = 30 * time.Second

// beforeContact is what every command that contacts a server with the
// stored credential does first (Decision 5): retry the server's pending
// chain ends (Decision 10), then one resume pass. Nothing of it happens
// inside an agent-safe run (whose child never reads the journal), with
// VARLATCH_TOKEN, or when the server has no remote renewal files. It
// never fails the command: what it did is said on stderr.
func (r *Run) beforeContact(server string) {
	if clientctx.AgentRunOf(r.Env) != "" || r.Getenv("VARLATCH_TOKEN") != "" {
		return
	}
	m := r.renewalMachine(server)
	if !remoterenewal.FilesOf(r.Env, m.Server).Exists() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
	defer cancel()
	ends, res, err := m.Contact(ctx)
	var sealed *clientctx.ProtectionError
	if errors.As(err, &sealed) {
		return // the command cannot open the stored credential either, and says so
	}
	if err != nil {
		_ = r.warn("varlatch: remote renewal for " + shownServer(server) + " could not be resumed (" + err.Error() + "); the command goes on with the stored credential.")
		return
	}
	for _, e := range ends {
		r.sayChainEnd(server, e, "")
	}
	r.sayResumed(server, res)
}

// canAskTimeout bounds asking whether a refused session can still ask.
const canAskTimeout = 10 * time.Second

// checkCanAsk asks the server whether the stored session it refused may
// still ask for a renewal (ADR-0082 Decision 2), nil when there is no answer.
func (r *Run) checkCanAsk(server string) *remoterenewal.AskAnswer {
	if clientctx.AgentRunOf(r.Env) != "" || r.Getenv("VARLATCH_TOKEN") != "" {
		return nil
	}
	m := r.renewalMachine(server)
	if !remoterenewal.FilesOf(r.Env, m.Server).Exists() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), canAskTimeout)
	defer cancel()
	answer, err := m.CheckCanAsk(ctx)
	if err != nil {
		return nil // the command's own error is what counts
	}
	return answer
}

// sayWhatHelps follows the error of a command whose stored session the
// server refused with the one command that helps: a renewal on an enrolled
// machine that may still ask for one, else a sign-in. It also gives the
// sign-in warning back that warnIfExpiring held, when it was not about that.
func (r *Run) sayWhatHelps(err error) {
	held := r.clients.heldExpiry
	r.clients.heldExpiry = ""
	var api *apiclient.APIError
	if len(r.stored) == 0 || !errors.As(err, &api) || api.Status != 401 {
		r.warnExpiryOnce(held)
		return
	}
	server := r.stored[len(r.stored)-1].server
	r.next = r.signInStep(server)
	answer := r.checkCanAsk(server)
	if answer == nil {
		if held != "" && r.Assisted.On {
			r.saySignIn()
			return
		}
		r.warnExpiryOnce(held)
		return
	}
	at := atServer(server)
	if !answer.CanAsk && r.Assisted.On {
		r.saySignIn()
		return
	}
	if !answer.CanAsk {
		_ = r.warn("This computer can no longer ask for a new session. Sign in again:\n  varlatch login" + at)
		return
	}
	r.next = r.renewStep(server)
	if r.Assisted.On {
		_ = r.warn("Coding agent: the person can renew this session from their phone. Do not sign in again. Run this yourself; it returns at once with a link:\n  " +
			r.next.run + "\nGive them the link, and stop. Run your command again after they say they approved.")
		return
	}
	_ = r.warn("You don't have to sign in again. Run this, then approve on your phone:\n  varlatch session renew --remote --wait" + at)
}

// saySignIn tells a coding agent to start the sign-in of r.next, which does
// not wait for a browser here.
func (r *Run) saySignIn() {
	if r.next != nil {
		_ = r.warn("Coding agent: this session is over, and the person has to sign in again. Run this yourself; it returns at once with an address and a code:\n  " +
			r.next.run + "\nGive them both, and stop until they say they approved.")
	}
}

// sayResumed says on stderr what a resume pass changed.
func (r *Run) sayResumed(server string, res remoterenewal.Result) {
	if res.Stale {
		return
	}
	shown := shownServer(server)
	switch res.Outcome {
	case remoterenewal.OutcomeApproved:
		_ = r.warn("varlatch: renewed session for " + shown + " installed from the approval on another device" + untilText(res.CredentialExpiresAt) + ".")
	case remoterenewal.OutcomeDenied, remoterenewal.OutcomeExpired, remoterenewal.OutcomeCancelled, remoterenewal.OutcomeCapped, remoterenewal.OutcomeRefused:
		_ = r.warn("varlatch: the remote renewal request for " + shown + " ended: " + res.Outcome + ruleText(res.Rule) + ".")
	case remoterenewal.OutcomeLapsed:
		_ = r.warn("varlatch: the approved session for " + shown + " expired before this machine used it; sign in at this machine again.")
	case remoterenewal.OutcomeChainEnded:
		_ = r.warn("varlatch: this machine's session for " + shown + " ended; sign in at this machine again.")
	case remoterenewal.OutcomeSignInAgain:
		_ = r.warn("varlatch: this machine's session for " + shown + " can no longer be renewed remotely; sign in at this machine again.")
	case remoterenewal.OutcomeReplaced:
		_ = r.warn("varlatch: a remote renewal for " + shown + " was approved after this machine signed in again or out; its chain is being ended.")
	case remoterenewal.OutcomeBadProof:
		_ = r.warn("varlatch: the remote renewal for " + shown + " is waiting: " + errText(res.Err) + ".")
	}
}

func untilText(at string) string {
	if at == "" {
		return ""
	}
	return " (expires " + templateTime(at) + ")"
}

func ruleText(rule string) string {
	if rule == "" {
		return ""
	}
	return " (" + shownValue(rule) + ")"
}

func errText(err error) string {
	if err == nil {
		return "no answer"
	}
	return clientctx.MaskURLInValue(varlatchToken.ReplaceAllLiteralString(err.Error(), Redacted))
}

// sayChainEnd says what retrying a pending chain end did. who is
// "logout" or "sign-in" for the command that wrote it, "" for a retry.
func (r *Run) sayChainEnd(server string, e remoterenewal.EndResult, who string) {
	shown := shownServer(server)
	switch e.Answer {
	case remoterenewal.Dropped:
		if who == "" {
			_ = r.warn("varlatch: an earlier sign-out or sign-in for " + shown + " did not take effect; its remote renewal chain stays with the stored session.")
		}
	case remoterenewal.EndEnded:
		if who == "" {
			_ = r.warn("varlatch: the earlier remote renewal chain for " + shown + " is ended.")
		}
	case remoterenewal.EndUnknown:
		_ = r.warn("varlatch: the server no longer knows this machine's earlier sessions for " + shown + "; nothing left to end.")
	case remoterenewal.EndNotTip:
		_ = r.warn("varlatch: this machine's remote renewal chain for " + shown + " has a newer session this CLI does not hold; end it from the dashboard (Account, Sessions). The CLI will retry.")
	default:
		what := "this machine's session and renewals stay live"
		if who == "sign-in" {
			what = "the previous session and its renewals stay live"
		}
		why := ""
		if remoterenewal.IsKind(e.Err, remoterenewal.KindTooOld) {
			why = " (the server does not support remote renewal: it is older than this CLI)"
		} else if e.Err != nil {
			why = " (" + errText(e.Err) + ")"
		}
		if who == "" {
			_ = r.warn("varlatch: the remote renewal chain for " + shown + " could not be ended yet" + why + "; " + what + liveUntilText(e.LastExpiry) + " from the dashboard; the CLI will retry.")
		}
	}
}

// liveUntilText is how long what was not ended stays live, before
// " from the dashboard": until its expiry or until ended, or, for a
// session without an expiry, until ended.
func liveUntilText(at string) string {
	if at == "" {
		return " until ended"
	}
	return " until " + templateTime(at) + " or until ended"
}

// storeSignIn is the one replacement routine of every sign-in (browser,
// device collection, guided sign-in, token): entry is stored with how it
// was made (signInMethod, Decision 1), under one hold of the CLI lock with
// a pending chain end for an enrolled or staged entry it replaces
// (Amendment 1). It gives the entry it replaced and whether that one's
// chain is being ended; endChains then retries the end.
func (r *Run) storeSignIn(server string, entry jsjson.Object, method string) (remoterenewal.Signed, error) {
	// Only the sign-ins remote renewal accepts are recorded: a token or
	// OIDC entry stays as the TypeScript CLI writes it (the handover
	// contract: both CLIs write credentials.json alike), and enable
	// refuses an entry without signInMethod. Inside an agent-safe run
	// every sign-in is refused before this, and the lock refuses the store
	// too.
	if method == remoterenewal.SignInBrowser || method == remoterenewal.SignInDevice {
		entry = entry.Set("signInMethod", method)
	}
	return r.renewalMachine(server).Replace(entry)
}

// endReplacedChain ends the chain of the entry a sign-in replaced and says
// how it went, on stderr (say for the success line). It gives the machine's
// name when that chain was still allowed to ask.
func (r *Run) endReplacedChain(ctx context.Context, server string, signed remoterenewal.Signed, say func(string) error) string {
	ends, err := r.renewalMachine(server).RetryChainEnds(ctx)
	if err != nil {
		_ = r.warn("varlatch: the previous session's remote renewal chain could not be ended (" + err.Error() + "); the previous session and its renewals stay live" + liveUntilText(signed.LastExpiry) + " from the dashboard; the CLI will retry.")
		return ""
	}
	name := ""
	for _, e := range ends {
		// The last one is the entry this sign-in replaced.
		name = e.MachineName
		switch e.Answer {
		case remoterenewal.EndEnded:
			_ = say("Previous session and its remote renewals ended.")
		case remoterenewal.EndUnknown, remoterenewal.EndNotTip:
			r.sayChainEnd(server, e, "sign-in")
		case remoterenewal.Dropped:
		default:
			why := ""
			if remoterenewal.IsKind(e.Err, remoterenewal.KindTooOld) {
				why = " (the server does not support remote renewal: it is older than this CLI)"
			}
			_ = r.warn("varlatch: the previous session and its renewals stay live" + liveUntilText(e.LastExpiry) + " from the dashboard" + why + "; the CLI will retry.")
		}
	}
	return name
}

// keepAsking is what a sign-in does when the session it replaced was allowed
// to ask for more time as name ("" when it was not): that ended with the
// session, so a person at a terminal is offered to turn it on again, and
// everyone else is told how. It always takes a passkey. The sign-in is done:
// nothing here fails it. ask is whether the command may ask, open whether it
// may open the confirmation page.
func (r *Run) keepAsking(server, name string, ask, open bool, say func(string) error) {
	if name == "" || r.Getenv("VARLATCH_TOKEN") != "" {
		return
	}
	enable := "varlatch session remote-renewal enable --server " + commandServer(server)
	if !ask || r.Assisted.On || !isTerminal(r.Stdin) || !isTerminal(r.Stdout) || !consoleShows() {
		_ = say("This computer could ask for more time as " + quoted(name) + ", which ended with the previous session. To turn it on again: " + enable)
		return
	}
	yes, err := newTerminalPrompter(r).confirm(quoted(name)+" could ask you for more time. Keep that on?", true)
	if err != nil {
		_ = r.out("\n")
	}
	if err != nil || !yes {
		_ = say("It is off. To turn it on later: " + enable)
		return
	}
	m := r.renewalMachine(server)
	ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
	res, err := m.Enable(ctx)
	cancel()
	if err == nil && res.Status == remoterenewal.EnrollmentPending {
		_ = say("Confirm with your passkey: " + Printable(res.ConfirmURL) + "\nWaiting... (Ctrl+C skips this; you stay signed in.)")
		// Only a page of the server the person just signed in to is opened.
		if page := strings.TrimRight(server, "/"); open && openBrowser(r.Env) && strings.HasPrefix(res.ConfirmURL, page+"/") {
			r.openSignInPage(page, res.ConfirmURL)
		}
		res, err = r.waitEnrollment(m, res, 0)
	}
	if err == nil && res.Status == remoterenewal.EnrollmentConfirmed {
		_ = say("Done. This computer can ask you for more time.")
		return
	}
	why := ""
	if err == nil {
		err = res.Err
	}
	if err != nil {
		why = " (" + errText(err) + ")"
	}
	_ = r.warn("varlatch: you are signed in, but this computer cannot ask for more time yet" + why + ". To try again: " + enable)
}

// renewalTicker is the `varlatch run` parent's resume pass every minute
// while the command runs and a renewal is outstanding (Decision 5), with
// backoff while the server cannot be reached. An installed successor
// becomes the parent's bearer (tokenNow). It gives the function that stops
// it.
func (r *Run) renewalTicker(server string, installed func(token string)) func() {
	m := r.renewalMachine(server)
	if clientctx.AgentRunOf(r.Env) != "" || r.Getenv("VARLATCH_TOKEN") != "" {
		return func() {}
	}
	// stopping cancels the pass in flight: the end of the run never waits
	// on the network.
	stopping, cancelAll := context.WithCancel(context.Background())
	var once sync.Once
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait := renewalTickInterval
		for {
			select {
			case <-stopping.Done():
				return
			case <-time.After(wait):
			}
			if !remoterenewal.FilesOf(r.Env, m.Server).Exists() {
				continue
			}
			outstanding, err := m.Outstanding()
			if err != nil || outstanding == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(stopping, renewalContactTimeout)
			res, err := m.Resume(ctx)
			cancel()
			if stopping.Err() != nil {
				return
			}
			switch {
			case err != nil:
				wait = min(wait*2, 10*time.Minute)
				continue
			case res.Outcome == remoterenewal.OutcomeUnreachable:
				wait = min(wait*2, 10*time.Minute)
				continue
			}
			wait = renewalTickInterval
			if res.Outcome == remoterenewal.OutcomeApproved {
				if entry, err := clientctx.LoadCredential(server, r.Env); err == nil {
					installed(clientctx.EntryToken(entry))
				}
			}
			if !res.Kept() && !res.Stale {
				r.sayResumed(server, res)
			}
		}
	}()
	return func() {
		once.Do(cancelAll)
		// A write under the lock may be finishing: give it a moment, never
		// the network's timeout.
		select {
		case <-done:
		case <-time.After(renewalStopGrace):
		}
	}
}

// renewalStopGrace is how long stopping the parent's resume pass waits for
// a pass that is finishing its writes.
const renewalStopGrace = 2 * time.Second

// renewalTickInterval is the parent's resume interval (a variable for
// tests).
var renewalTickInterval = time.Minute

// remoteRenewalStatus is status --json's remoteRenewal for a stored
// server (ADR-0074 Decision 9), read offline from the remote renewal files;
// nil (left out) when there is nothing to report (not enrolled, nothing
// pending, recorded or being ended), and inside an agent-safe run, whose
// child reads none of them.
func (r *Run) remoteRenewalStatus(server string, credential any) any {
	if clientctx.AgentRunOf(r.Env) != "" {
		return nil
	}
	st, err := remoterenewal.ReadStatus(r.Env, clientctx.StoredServerKey(server), credential)
	if err != nil {
		st = remoterenewal.Status{}
	}
	if !st.Enrolled && st.Pending == nil && st.LastOutcome == "" && st.RetryAfter == "" && !st.ChainEndPending {
		// Nothing to report: left out, so status --json stays what the
		// TypeScript CLI prints (the handover contract).
		return nil
	}
	var pending any
	if p := st.Pending; p != nil && p.RequestID != "" {
		pending = jsjson.Object{
			{Key: "requestedAt", Value: nullIfEmpty(p.RequestedAt)},
			{Key: "expiresAt", Value: nullIfEmpty(p.ExpiresAt)},
			{Key: "url", Value: renewalPageURL(server, p.RequestID)},
		}
	}
	doc := jsjson.Object{{Key: "enrolled", Value: st.Enrolled}}
	if st.Disabled {
		// Turned off for the chain (an addition, left out when false).
		doc = append(doc, jsjson.Member{Key: "disabled", Value: true})
	}
	if st.Ask != nil {
		// What the server said when it last refused this session (an
		// addition, left out until then).
		doc = append(doc, jsjson.Member{Key: "canAsk", Value: st.Ask.CanAsk}, jsjson.Member{Key: "canAskCheckedAt", Value: st.Ask.At})
	}
	return append(doc, jsjson.Object{
		{Key: "pending", Value: pending},
		{Key: "lastOutcome", Value: nullIfEmpty(st.LastOutcome)},
		{Key: "retryAfter", Value: nullIfEmpty(st.RetryAfter)},
		{Key: "chainEndPending", Value: st.ChainEndPending},
	}...)
}

// renewalPageURL is the dashboard's request page of a renewal request
// (ADR-0074 Decision 6: /me/renewals/<id>).
func renewalPageURL(server, id string) string {
	return clientctx.StoredServerKey(server) + "/me/renewals/" + url.PathEscape(id)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// logoutChain is logout for a server with remote renewal state (ADR-0074
// Decision 10): with --forget-chain the entry, the pending chain ends and
// the key go without contacting the server; with a chain (a confirmed key,
// a staged enrollment or an outstanding renewal) the pending chain end and
// the store's removal are written under one hold of the CLI lock, then the
// end route is called. done is false for a server without a chain, which
// logs out as before.
func (r *Run) logoutChain(t clientctx.Entry) (bool, error) {
	if clientctx.AgentRunOf(r.Env) != "" {
		return false, nil
	}
	shown := shownServer(t.Server)
	m := r.renewalMachine(t.Server)
	if hasArg(r.Args, "--forget-chain") {
		last, err := m.ForgetChain()
		if err != nil {
			return true, err
		}
		return true, r.println(shown + ": removed locally without contacting the server; this machine's session and renewals stay live" + liveUntilText(last) + " from the dashboard.")
	}
	if err := m.ForgetName(); err != nil {
		return true, err
	}
	has, err := m.HasChain()
	if err != nil || !has {
		return false, err
	}
	signed, err := m.Logout(clientctx.EntryToken(t.Credential))
	if err != nil {
		return true, err
	}
	if !signed.Changed {
		return true, Fail(shown+": the stored credential changed while logging out; nothing was removed. Run varlatch logout again.", ExitFailure)
	}
	ctx, cancel := context.WithTimeout(context.Background(), renewalContactTimeout)
	defer cancel()
	ends, err := m.RetryChainEnds(ctx)
	if err != nil {
		return true, err
	}
	stays := shown + ": removed locally; this machine's session and renewals stay live" + liveUntilText(signed.LastExpiry) + " from the dashboard; the CLI will retry."
	if len(ends) == 0 {
		return true, r.println(stays)
	}
	for _, e := range ends {
		var line string
		switch e.Answer {
		case remoterenewal.EndEnded:
			line = shown + ": credential and its remote renewals revoked and removed."
		case remoterenewal.EndUnknown:
			line = shown + ": removed; the server no longer knows this machine's sessions."
		case remoterenewal.EndNotTip:
			line = shown + ": removed locally; this machine's remote renewal chain has a newer session this CLI does not hold: end it from the dashboard (Account, Sessions). The CLI will retry."
		case remoterenewal.Dropped:
			line = shown + ": removed."
		default:
			line = shown + ": removed locally; this machine's session and renewals stay live" + liveUntilText(e.LastExpiry) + " from the dashboard; the CLI will retry."
			if remoterenewal.IsKind(e.Err, remoterenewal.KindTooOld) {
				// The server dropped remote renewal (an older release):
				// the plain revoke still ends the stored credential.
				if failure, err := r.revokeStored(t.Server, signed.Previous); err == nil && failure == "" {
					line = shown + ": credential revoked and removed; the server does not support remote renewal (it is older than this CLI), so earlier renewals stay live" + liveUntilText(e.LastExpiry) + " from the dashboard; the CLI will retry."
				}
			} else if e.Err != nil {
				_ = r.warn("varlatch: the end call to " + shown + " failed (" + errText(e.Err) + ").")
			}
		}
		if err := r.println(line); err != nil {
			return true, err
		}
	}
	return true, nil
}

// forgetChainOnly is `logout --forget-chain` for a server without a store
// entry: its pending chain ends, renewal and keys go, without contacting
// the server.
func (r *Run) forgetChainOnly(server string) error {
	if err := clientctx.RefuseInAgentRun(r.Env); err != nil {
		return err
	}
	m := r.renewalMachine(server)
	if !remoterenewal.FilesOf(r.Env, m.Server).Exists() {
		return Fail("No stored credential or remote renewal state for "+shownServer(server), ExitFailure)
	}
	last, err := m.ForgetChain()
	if err != nil {
		return err
	}
	return r.println(shownServer(server) + ": remote renewal state removed locally without contacting the server; this machine's earlier sessions and renewals stay live" + liveUntilText(last) + " from the dashboard.")
}
