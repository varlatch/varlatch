// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/write"
)

// The host commands of moving an installation (ADR-0059 step 6, slice 6.9,
// decision 13; issue #103), which `varlatch move` and `varlatch admin
// reenroll` run:
//
//	varlatchd admin reenroll (--all | --identity <id>...) [--hours <1-168>] [--json]
//	varlatchd admin public-url-changed --from <the previous public URL> [--to <url> --ingress <ingress> [--listen-https <address>]]
//	varlatchd admin move-facts
//	varlatchd admin config check
//
// reenroll and public-url-changed write, through the daemon's socket, else
// offline under the lock (control.go); move-facts reads the same way;
// config check reads the configuration file only. The links reenroll
// prints are its standard output and nothing else: never logged, never in
// an audit event (only their expiry), never in the move's journal.

const (
	reenrollUsage         = "Usage: varlatchd admin reenroll (--all | --identity <id> ...) [--hours <1-168>] [--json]"
	publicURLChangedUsage = "Usage: varlatchd admin public-url-changed --from <the previous public URL> [--to <the new public URL> --ingress <public|external|local> [--listen-https <address>]]"
	moveFactsUsage        = "Usage: varlatchd admin move-facts"
	configCheckUsage      = "Usage: varlatchd admin config check"
)

// isMoveCommand is whether sub is one of the commands above that run
// through the socket (config check never does).
func isMoveCommand(sub string) bool {
	return sub == "reenroll" || sub == "public-url-changed" || sub == "move-facts"
}

type reenrollArgs struct {
	all   bool
	ids   []string
	hours int
	json  bool
}

// parseReenroll checks reenroll's arguments: "" when well formed.
func parseReenroll(rest []string) (reenrollArgs, string) {
	var a reenrollArgs
	for i := 0; i < len(rest); i++ {
		switch f := rest[i]; {
		case f == "--all" && !a.all:
			a.all = true
		case f == "--json" && !a.json:
			a.json = true
		case f == "--identity" && i+1 < len(rest) && rest[i+1] != "":
			a.ids = append(a.ids, rest[i+1])
			i++
		case f == "--hours" && a.hours == 0 && i+1 < len(rest):
			h, err := strconv.Atoi(rest[i+1])
			if err != nil || h < 1 || h > int(auth.ReenrollTTLMax/time.Hour) {
				return a, reenrollUsage + " (--hours: a whole number of hours from 1 to 168)"
			}
			a.hours = h
			i++
		default:
			return a, reenrollUsage
		}
	}
	if a.all == (len(a.ids) > 0) {
		return a, reenrollUsage
	}
	return a, ""
}

// publicURLChangedArgs are public-url-changed's arguments. With expect
// (--to and --ingress given), the running varlatchd must serve to on
// ingress, on the public ingress with listenHTTPS as its HTTPS listener,
// or nothing is removed: `varlatch move` passes what it checked.
type publicURLChangedArgs struct {
	from, to, ingress, listenHTTPS string
	expect                         bool
}

// parsePublicURLChanged checks public-url-changed's arguments.
func parsePublicURLChanged(rest []string) (publicURLChangedArgs, string) {
	var a publicURLChangedArgs
	seen := map[string]bool{}
	for i := 0; i < len(rest); i += 2 {
		f := rest[i]
		if i+1 >= len(rest) || seen[f] || rest[i+1] == "" {
			return a, publicURLChangedUsage
		}
		seen[f] = true
		v := rest[i+1]
		switch f {
		case "--from":
			a.from = v
		case "--to":
			a.to = v
		case "--ingress":
			a.ingress = v
		case "--listen-https":
			a.listenHTTPS = v
		default:
			return a, publicURLChangedUsage
		}
	}
	if _, err := parseHTTPURL(a.from); err != nil {
		return a, publicURLChangedUsage
	}
	a.expect = a.to != "" || a.ingress != "" || a.listenHTTPS != ""
	if !a.expect {
		return a, ""
	}
	if _, err := parseHTTPURL(a.to); err != nil || (a.ingress == "public") != (a.listenHTTPS != "") ||
		a.ingress != "public" && a.ingress != "external" && a.ingress != "local" {
		return a, publicURLChangedUsage
	}
	return a, ""
}

// runningMismatch is why the running configuration does not serve what a
// public-url-changed with expectations names, "" when it does.
func runningMismatch(cfg *config.Config, a publicURLChangedArgs) string {
	publicURL, ingress, listenHTTPS := ingressOf(cfg)
	runs := "no public_url"
	if publicURL != nil {
		runs = *publicURL
	}
	runs += " (" + ingress + " ingress"
	if listenHTTPS != nil {
		runs += ", listen_https " + *listenHTTPS
	}
	runs += ")"
	switch {
	case publicURL == nil || !sameOrigin(*publicURL, a.to):
		return "varlatchd runs with " + runs + ", not " + a.to
	case ingress != a.ingress:
		return "varlatchd runs with " + runs + ", not the " + a.ingress + " ingress"
	case a.ingress == "public" && (listenHTTPS == nil || *listenHTTPS != a.listenHTTPS):
		return "varlatchd runs with " + runs + ", not listen_https " + a.listenHTTPS
	}
	return ""
}

// sameOrigin is whether two URLs name the same origin (scheme, host in
// any case, the scheme's default port or none).
func sameOrigin(a, b string) bool {
	origin := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		host := strings.ToLower(u.Host)
		if p := u.Port(); u.Scheme == "https" && p == "443" || u.Scheme == "http" && p == "80" {
			host = strings.TrimSuffix(host, ":"+p)
		}
		return u.Scheme + "://" + host
	}
	return origin(a) == origin(b)
}

func parseHTTPURL(raw string) (string, error) {
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		return "", fmt.Errorf("not an http(s) URL")
	}
	return raw, nil
}

// moveUsage is a move command's usage error ("" when its arguments are
// well formed), checked before anything is sent or opened.
func moveUsage(sub string, rest []string) string {
	switch sub {
	case "reenroll":
		_, msg := parseReenroll(rest)
		return msg
	case "public-url-changed":
		_, msg := parsePublicURLChanged(rest)
		return msg
	case "move-facts":
		if len(rest) != 0 {
			return moveFactsUsage
		}
	}
	return ""
}

type reenrollLink struct {
	IdentityID        string `json:"identityId"`
	Name              string `json:"name"`
	InstallationAdmin bool   `json:"installationAdmin"`
	Link              string `json:"link"`
	ExpiresAt         string `json:"expiresAt"`
}

// runMoveCommand runs reenroll, public-url-changed or move-facts with env,
// in the daemon or offline.
func runMoveCommand(ctx context.Context, env *hostEnv, sub string, rest []string, stdout, stderr io.Writer) int {
	what := "varlatchd admin " + sub
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s: %s\n", what, err.Error())
		return ExitFailure
	}
	svc := auth.New(env.store, auth.Options{PublicURL: env.cfg.PublicURL})
	switch sub {
	case "move-facts":
		facts, err := svc.MoveFacts(ctx)
		if err != nil {
			return fail(err)
		}
		publicURL, ingress, listenHTTPS := ingressOf(env.cfg)
		// The running configuration's address, ingress and HTTPS listener
		// (through the socket, the daemon's own): `varlatch move` checks
		// them before it asks public-url-changed to remove passkeys with
		// the same expectations, which this varlatchd checks (guarded).
		return printJSON(stdout, stderr, what, struct {
			PublicURL   *string `json:"publicUrl"`
			Ingress     string  `json:"ingress"`
			ListenHTTPS *string `json:"listenHttps"`
			Guarded     bool    `json:"publicUrlChangedGuard"`
			auth.MoveFacts
		}{publicURL, ingress, listenHTTPS, true, facts})

	case "public-url-changed":
		a, _ := parsePublicURLChanged(rest)
		if a.expect && env.serving == nil {
			// The expectations are the running varlatchd's to meet: offline,
			// only the configuration file would answer for it.
			fmt.Fprintf(stderr, "%s: --to needs the running varlatchd, and it is not running: start it, then run this again; nothing was removed\n", what)
			return ExitFailure
		}
		if env.cfg.PublicURL == nil {
			fmt.Fprintf(stderr, "%s: varlatchd.conf sets no public_url; set the new public URL and restart varlatchd first\n", what)
			return ExitConfig
		}
		// Every person exclusive, in id order, before their passkeys and
		// sessions go, as the TypeScript code locks them.
		people, err := svc.PeopleIDs(ctx)
		if err != nil {
			return fail(err)
		}
		gates := make([]write.Gate, len(people))
		for i, id := range people {
			gates[i] = write.Person(id, write.Exclusive)
		}
		ctx, release, err := env.gates.Acquire(ctx, gates...)
		if err != nil {
			return fail(err)
		}
		defer release()
		// Checked here, holding every person's gate, right before the
		// removal: the running configuration is this process's, and stays
		// as it is for as long as the process runs, so nothing can change
		// between this check and the removal.
		if a.expect {
			if why := runningMismatch(env.cfg, a); why != "" {
				fmt.Fprintf(stderr, "%s: %s; nothing was removed\n", what, why)
				return ExitConfig
			}
		}
		done, err := svc.CompletePublicURLChange(ctx, a.from, env.cfg.PublicURL.String())
		if err != nil {
			return fail(err)
		}
		return printJSON(stdout, stderr, what, map[string]any{
			"from": done.From, "to": done.To, "passkeysRemoved": done.PasskeysRemoved,
			"sessionsEnded": done.SessionsEnded, "browserCredentialsRevoked": done.BrowserCredentialsRevoked,
		})

	case "reenroll":
		a, _ := parseReenroll(rest)
		// The people shared (every one with --all), as recovery takes its
		// subject: a link waits for a change that holds a person (a
		// retirement) to end.
		subjects := a.ids
		if a.all {
			var err error
			if subjects, err = svc.PeopleIDs(ctx); err != nil {
				return fail(err)
			}
		}
		var gates []write.Gate
		for _, id := range subjects {
			gates = append(gates, write.Person(id, write.Shared))
		}
		if len(gates) > 0 {
			var release func()
			var err error
			if ctx, release, err = env.gates.Acquire(ctx, gates...); err != nil {
				return fail(err)
			}
			defer release()
		}
		in := auth.Reenroll{All: a.all, IdentityIDs: a.ids, TTL: time.Duration(a.hours) * time.Hour}
		grants, err := svc.IssueReenrollmentGrants(ctx, in)
		if err != nil {
			return fail(err)
		}
		base := issuer(env.cfg)
		links := make([]reenrollLink, len(grants))
		for i, g := range grants {
			links[i] = reenrollLink{IdentityID: g.IdentityID, Name: g.Name, InstallationAdmin: g.InstallationAdmin, Link: base + "/enroll#" + g.Token, ExpiresAt: auth.ISO(g.ExpiresAt)}
		}
		if a.json {
			return printJSON(stdout, stderr, what, map[string]any{"links": links})
		}
		var b strings.Builder
		b.WriteString("One-time re-enrollment links. Each adds a passkey to that person's existing identity;\n")
		b.WriteString("send each only to its person, over a channel you trust:\n")
		for _, l := range links {
			admin := ""
			if l.InstallationAdmin {
				admin = " (Installation Admin)"
			}
			fmt.Fprintf(&b, "  %s%s [%s]\n    %s\n", l.Name, admin, l.IdentityID, l.Link)
		}
		expires := "-"
		if len(links) > 0 {
			expires = links[0].ExpiresAt
		}
		fmt.Fprintf(&b, "Expire: %s.\n", expires)
		_, _ = io.WriteString(stdout, b.String())
		return ExitOK
	}
	return adminUsage(stderr, "unknown command "+sub)
}

// configFacts are what `admin config check` reports of a configuration:
// what `varlatch move` reads and checks, without parsing the file itself.
type configFacts struct {
	PublicURL *string `json:"publicUrl"`
	// Ingress is how browsers reach the installation (go/README.md, "The
	// ingress modes side by side"): "public" (listen_https), "local"
	// (public_url on this machine, or none), else "external" (a proxy).
	Ingress     string  `json:"ingress"`
	Listen      string  `json:"listen"`
	ListenHTTPS *string `json:"listenHttps"`
	Tailnet     bool    `json:"tailnet"`
	DataDir     string  `json:"dataDir"`
	// Guarded is that this varlatchd's public-url-changed takes --to,
	// --ingress and --listen-https (`varlatch move` checks it before a
	// move changes anything).
	Guarded bool `json:"publicUrlChangedGuard"`
	// ActsAsOwner is actsAsOwner (privileges.go).
	ActsAsOwner bool `json:"actsAsOwner"`
}

// ingressOf is a configuration's public URL (no trailing slash), its
// ingress and, on the public ingress, its HTTPS listener.
func ingressOf(cfg *config.Config) (publicURL *string, ingress string, listenHTTPS *string) {
	ingress = "local"
	if cfg.PublicURL != nil {
		s := strings.TrimSuffix(cfg.PublicURL.String(), "/")
		publicURL = &s
		host := cfg.PublicURL.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && !strings.HasSuffix(host, ".localhost") && (ip == nil || !ip.IsLoopback()) {
			ingress = "external"
		}
	}
	if cfg.PublicHTTPS != nil {
		ingress = "public"
		l := cfg.PublicHTTPS.Listen
		listenHTTPS = &l
	}
	return publicURL, ingress, listenHTTPS
}

// runConfigCheck is `admin config check`: the configuration file parsed
// (an invalid one already refused with 78), and its facts as JSON.
func runConfigCheck(cfg *config.Config, stdout, stderr io.Writer) int {
	f := configFacts{Listen: cfg.Listen, Tailnet: cfg.Tailnet != nil, DataDir: cfg.DataDir, ActsAsOwner: actsAsOwner, Guarded: true}
	f.PublicURL, f.Ingress, f.ListenHTTPS = ingressOf(cfg)
	b, err := json.Marshal(f)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin config check: %v\n", err)
		return ExitFailure
	}
	fmt.Fprintln(stdout, string(b))
	return ExitOK
}
