// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"strings"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// `varlatch session protection`: the stored sign-ins sealed with a key only
// this machine can use (clientctx/protection.go). Off until it is turned on.

const (
	protectionEnable  = "varlatch session protection enable"
	protectionDisable = "varlatch session protection disable"
)

// sessionProtection is the group's dispatch.
func (r *Run) sessionProtection(args []string) error {
	if len(args) == 0 {
		return UsageOnly(sessionUsage)
	}
	run, booleans := map[string]func(*ParsedOptions) error{
		"enable": r.protectionEnable, "disable": r.protectionDisable, "reset": r.protectionReset,
	}[args[0]], []string{"--json"}
	if run == nil {
		return UsageErrorWithUsage("varlatch session protection: unknown subcommand "+shownArgument(args[0]), "\n"+sessionUsage)
	}
	if args[0] == "reset" {
		booleans = append(booleans, "--force")
	}
	parsed, err := strictOptions("session protection "+args[0], args[1:], OptionSpec{Booleans: booleans}, sessionUsage)
	if err != nil {
		return err
	}
	if credseal.Machine == nil {
		return Fail("varlatch session protection: needs a Mac with a Secure Enclave, the only key store the CLI can use. Nothing was changed.", ExitConfig)
	}
	return run(parsed)
}

// noKey is the refusal of a Mac that cannot make a key; any other error is
// given as it is.
func noKey(err error) error {
	if errors.Is(err, clientctx.ErrNoNewKey) {
		return Fail("varlatch session protection: this Mac cannot make a protected key ("+err.Error()+"). Nothing was changed.", ExitConfig)
	}
	return err
}

func (r *Run) protectionEnable(parsed *ParsedOptions) error {
	before, err := clientctx.ReadProtection(r.Env)
	if err != nil {
		return err
	}
	if err := clientctx.EnableProtection(r.Env); err != nil {
		return noKey(err)
	}
	after, err := clientctx.ReadProtection(r.Env)
	if err != nil {
		return err
	}
	changed := before == nil || before.State != clientctx.ProtectionOn
	replace := []string{}
	if changed {
		if replace, err = lastingCredentials(r.Env); err != nil {
			return err
		}
	}
	incomplete := after != nil && after.State == clientctx.ProtectionIncomplete
	if parsed.Has("--json") {
		if err := r.printProtection(after, jsjson.Member{Key: "changed", Value: changed}, jsjson.Member{Key: "replace", Value: shownList(replace)}); err != nil {
			return err
		}
	} else {
		lines := []string{"Protection was already on."}
		if changed {
			lines = []string{
				"Protection is on: the sign-ins stored here can only be opened on this Mac.",
				"Copies made before, such as backups, still hold the earlier sign-ins in plain text. Signing out and in again ends those.",
			}
		}
		for _, server := range replace {
			lines = append(lines, "The credential for "+server+" may never expire: replace it, and revoke the old one in the dashboard.")
		}
		if err := r.println(strings.Join(lines, "\n")); err != nil {
			return err
		}
	}
	if incomplete {
		_ = r.warn("varlatch: another command just left a copy of a sign-in in plain text. Run " + protectionEnable + " again in ten minutes to remove it.")
		return ExitWith(ExitTempfail)
	}
	return nil
}

func (r *Run) protectionDisable(parsed *ParsedOptions) error {
	was, err := clientctx.DisableProtection(r.Env)
	if err != nil {
		return err
	}
	if parsed.Has("--json") {
		return r.printProtection(nil, jsjson.Member{Key: "changed", Value: was})
	}
	if !was {
		return r.println("Protection was already off.")
	}
	return r.println("Protection is off: the sign-ins stored here are in plain text, readable by your user only.")
}

func (r *Run) protectionReset(parsed *ParsedOptions) error {
	removed, err := clientctx.ResetProtection(r.Env, parsed.Has("--force"))
	var unusable *clientctx.ProtectionError
	switch {
	case errors.Is(err, clientctx.ErrProtectionOff):
		return Fail("varlatch session protection reset: protection is off. Nothing was changed.", ExitFailure)
	case errors.Is(err, clientctx.ErrProtectionWorks):
		return Fail("varlatch session protection reset: everything stored opens on this Mac, so nothing was removed. To turn protection off, run "+protectionDisable+".", ExitFailure)
	case errors.As(err, &unusable):
		return Fail(unusable.Error()+"\nIf that never helps, varlatch session protection reset --force removes the stored sign-ins. Nothing was changed.", ExitDenied)
	case err != nil:
		return noKey(err)
	}
	after, err := clientctx.ReadProtection(r.Env)
	if err != nil {
		return err
	}
	if parsed.Has("--json") {
		return r.printProtection(after, jsjson.Member{Key: "changed", Value: true}, jsjson.Member{Key: "removed", Value: shownList(shownEach(removed))})
	}
	text := "Removed what this Mac cannot open. Protection stays on."
	if len(removed) > 0 {
		text += "\nRemoved sign-ins: " + shownServers(removed) + ". They stay live on their servers until they expire, or until you end them in the dashboard (Account, Sessions)."
	}
	return r.println(text + "\nSign in again with varlatch login.")
}

// lastingCredentials are the servers, as shown, whose stored credential has
// no recorded id or expiry, such as one given with --token-stdin: an
// earlier copy of it may work for good, and logout cannot revoke it.
func lastingCredentials(env Env) ([]string, error) {
	list, err := clientctx.ListCredentials(env)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, e := range list {
		if o, ok := e.Credential.(jsjson.Object); ok && !(jsjson.Truthy(o.Value("credentialId")) && jsjson.Truthy(o.Value("expiresAt"))) {
			out = append(out, shownServer(e.Server))
		}
	}
	return out, nil
}

func shownEach(servers []string) []string {
	out := make([]string, len(servers))
	for i, s := range servers {
		out[i] = shownServer(s)
	}
	return out
}

func shownList(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func (r *Run) printProtection(p *clientctx.Protection, more ...jsjson.Member) error {
	return r.printJSON(append(jsjson.Object{{Key: "version", Value: statusSchemaVersion}, {Key: "credentialProtection", Value: protectionJSON(p)}}, more...))
}

// protectionJSON is status --json's credentialProtection, null when
// protection is off.
func protectionJSON(p *clientctx.Protection) any {
	if p == nil {
		return nil
	}
	return jsjson.Object{{Key: "kind", Value: nullIfEmpty(p.Kind)}, {Key: "state", Value: p.State}}
}

// protectionNote is what status says on stderr about protection that does
// not work or is not complete, "" otherwise.
func protectionNote(p *clientctx.Protection) string {
	switch {
	case p == nil || p.State == clientctx.ProtectionOn:
		return ""
	case p.State == clientctx.ProtectionIncomplete:
		return "varlatch: protection is on, but a stored sign-in is still in plain text. Run " + protectionEnable + " to finish, or " + protectionDisable + " to turn it off."
	}
	return p.Err.Error()
}
