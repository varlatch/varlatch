// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"fmt"
	"strings"

	"github.com/varlatch/varlatch/go/server/watcher"
)

// watcherCheck is the offline watcher's line (ADR-0072 Decision 7): off, not
// paired, pair again, not watched, suspended, unknown yet, or watched, with
// the daemon's own facts (readiness, what it sent, when a beat was last
// accepted) apart from what the watcher service said. It makes no request:
// the running varlatchd's state (Live.Watcher), or offline the settings and
// the credential file's checks (never its content). Advisory: being unwatched
// never fails doctor.
func watcherCheck(in Inputs) Check {
	c := Check{ID: "watcher", Title: "Offline watcher (heartbeats to the watcher service)", Class: Advisory}
	cfg := in.Config
	if cfg.Watcher == nil {
		c.Status, c.Detail = Pass, "off: no heartbeat is sent (sudo varlatch admin watcher pair turns it on)"
		return c
	}
	const pair = "Pair again: get a Watcher Pairing Code in the portal, then run `sudo varlatch admin watcher pair`"
	var st watcher.Status
	running := in.Live != nil && in.Live.Watcher != nil
	if running {
		st = *in.Live.Watcher
	} else {
		st = watcher.OfflineStatus(cfg.Watcher, cfg.DataDir)
	}
	var parts []string
	if running {
		parts = append(parts, hostFacts(st), "the watcher service said: "+serviceFacts(st))
	} else if in.Live == nil {
		parts = append(parts, notRunning)
	}
	if st.CredentialMode != "" {
		parts = append(parts, "credential file: "+st.CredentialMode)
	}
	switch {
	case st.CredentialProblem != "":
		c.Status, c.Remedy = Fail, pair
		parts = append([]string{"not paired: the Watcher Credential's file cannot be used: " + st.CredentialProblem}, parts...)
	case st.PairAgain != "":
		c.Status, c.Remedy = Fail, pair
		parts = append([]string{"not watched: the watcher service ended this host's credential (" + st.PairAgain + ")"}, parts...)
	case !running:
		c.Status = Unknown
		if in.Live == nil {
			c.Remedy = startIt
		}
	case st.Coverage == watcher.CoverageWatched:
		c.Status = Pass
		parts = append([]string{"being watched"}, parts...)
	case st.Coverage == watcher.CoverageSuspended:
		c.Status, c.Remedy = Fail, "Nothing to do on this host: the watcher service suspended monitoring and resumes it by itself; its portal says since when"
		parts = append([]string{"monitoring suspended: " + st.Why}, parts...)
	case st.Coverage == watcher.CoverageUnknown:
		c.Status = Unknown
		parts = append([]string{"not known yet whether this server is being watched: " + st.Why}, parts...)
	default:
		c.Status, c.Remedy = Fail, "Check that this host reaches the watcher service (`varlatch admin watcher status` names the last failure); a stopped watch is resumed in the portal"
		parts = append([]string{"this server is not being watched: " + st.Why}, parts...)
	}
	c.Detail = strings.Join(parts, "; ")
	return c
}

// hostFacts are the daemon's own facts: what it saw and sent, and when a
// beat was last accepted.
func hostFacts(st watcher.Status) string {
	s := fmt.Sprintf("this host: ready %s, held %s, last beat sent %s, last beat accepted %s", yesNo(st.Ready), yesNo(st.Held), orNever(st.LastSent), orNever(st.LastAccepted))
	if st.LastError != "" {
		s += ", last failure: " + oneLine(st.LastError)
	}
	return s
}

// serviceFacts is what the watcher service said in its last accepted
// answer.
func serviceFacts(st watcher.Status) string {
	switch {
	case st.PairAgain != "":
		return "pair again (" + st.PairAgain + ")"
	case st.Monitoring == "":
		return "nothing yet"
	}
	s := st.Monitoring
	if st.Reason != "" {
		s += " (" + st.Reason + ")"
	}
	if st.Warning != "" {
		s += ", warning: " + st.Warning
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orNever(s string) string {
	if s == "" {
		return "never"
	}
	return s
}
