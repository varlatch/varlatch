// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"slices"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Who takes a nextStep.
const (
	agentDoes = "agent" // whoever ran the command, a coding agent or a script
	humanDoes = "human" // the person, in a browser or on a phone
)

// nextStep is what gets a command that stopped going again, the same shape
// for a sign-in, a renewal and an approval, as `next` in --json documents.
type nextStep struct {
	who string
	// do says what to do, in a sentence.
	do string
	// url and code are what the person opens and enters, and until when.
	url, code, expiresAt string
	// run is the command to run: at once when who is the agent, once the
	// person says they are done when who is the human.
	run string
}

// document is the step as --json shows it, null for none.
func (n *nextStep) document() any {
	if n == nil {
		return nil
	}
	return jsjson.Object{
		{Key: "who", Value: n.who},
		{Key: "do", Value: n.do},
		{Key: "url", Value: nullIfEmpty(n.url)},
		{Key: "code", Value: nullIfEmpty(n.code)},
		{Key: "expiresAt", Value: nullIfEmpty(n.expiresAt)},
		{Key: "run", Value: nullIfEmpty(n.run)},
	}
}

// cliName is how a suggested command starts: assisted mode stays on.
func (r *Run) cliName() string {
	if r.Assisted.On {
		return "varlatch --assisted"
	}
	return "varlatch"
}

// atServer is the --server option of a suggested command, with a place to
// fill in for a server whose address cannot be shown whole (it holds a
// password): a command without it would act on another server.
func atServer(server string) string {
	if shown := clientctx.DisplayServer(server); shown == server {
		return " --server " + shellWord(shown)
	}
	return " --server <url>"
}

// signInStep starts a sign-in that returns at once, nil inside an
// agent-safe run, which has none.
func (r *Run) signInStep(server string) *nextStep {
	if clientctx.AgentRunOf(r.Env) != "" {
		return nil
	}
	return &nextStep{
		who: agentDoes,
		do:  "Start a sign-in. It returns at once with an address and a code: give both to the person, and stop until they say they approved.",
		run: r.cliName() + " login --start --json" + atServer(server),
	}
}

// renewStep asks for a renewal, which also returns at once.
func (r *Run) renewStep(server string) *nextStep {
	return &nextStep{
		who: agentDoes,
		do:  "Ask for a renewed session. Do not sign in again. It returns at once with a link: give it to the person, and stop until they say they approved.",
		run: r.cliName() + " session renew --remote --json" + atServer(server),
	}
}

// renewApprovalText is what an agent does with a renewal's link.
const renewApprovalText = "Give the person this link, and stop until they say they approved it on a device where they are signed in. Do not sign in again. Then run the command that failed again: it picks up the new session."

// asksJSON is whether the command line asks for a JSON document: --json
// before any `--`. It means something else for `request` (the body it
// sends), `run`'s stdout is its command's, and `mcp`'s and a hook's are a
// protocol's.
func (r *Run) asksJSON() bool {
	switch r.Command {
	case "request", "run", "mcp":
		return false
	case "agents":
		if len(r.Args) > 0 && r.Args[0] == "hook" {
			return false
		}
	}
	return slices.Contains(beforeEndOfOptions(r.Args), "--json")
}

// errorCodes are the codes of failures that have none from the server, by
// exit status.
var errorCodes = map[int]string{
	ExitUsage:            "USAGE",
	ExitUnavailable:      "SERVER_UNREACHABLE",
	ExitTempfail:         "WAITING",
	ExitDenied:           "NOT_AUTHENTICATED",
	ExitRenewalRefused:   "RENEWAL_REFUSED",
	ExitRenewalExpired:   "RENEWAL_EXPIRED",
	ExitRenewalCancelled: "RENEWAL_CANCELLED",
}

// printError follows a failure's text on stderr with one JSON document on
// stdout, for a command line with --json that printed none.
func (r *Run) printError(cause error, message string, status int) {
	if r.printed || !r.asksJSON() {
		return
	}
	code := errorCodes[status]
	if code == "" {
		code = "FAILED"
	}
	var requestID any
	var api *apiclient.APIError
	if errors.As(cause, &api) {
		code = safeCode(api.Code)
		if id, ok := r.Secrets.SafeRequestID(api.RequestID); ok {
			requestID = id
		}
	}
	_ = r.printJSON(jsjson.Object{
		{Key: "version", Value: statusSchemaVersion},
		{Key: "error", Value: jsjson.Object{
			{Key: "code", Value: code},
			{Key: "message", Value: RedactDiagnostic(message, r.inFlight...)},
			{Key: "exitCode", Value: float64(status)},
			{Key: "requestId", Value: requestID},
			{Key: "next", Value: r.next.document()},
		}},
	})
}

// approvalStep is a step-up approval the person gives.
func (r *Run) approvalStep(approval any, rerun string) *nextStep {
	text := func(key string) string {
		v, _ := jsval.Get(approval, key)
		s, _ := v.(string)
		return Printable(s)
	}
	where := "Show the person the address."
	if text("url") == "" {
		where = "Ask the person to open the Varlatch dashboard, and approve request " + Printable(approvalIDOf(approval)) + "."
	}
	return &nextStep{
		who: humanDoes,
		do:  where + " They approve it themselves: do not open or approve it for them. Nothing was changed yet. Stop until they say they approved it, then run the command here.",
		url: text("url"), expiresAt: text("expiresAt"), run: Printable(rerun),
	}
}
