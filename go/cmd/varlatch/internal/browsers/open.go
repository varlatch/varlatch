// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"time"
)

// What a link opened with (Decision 8's `opened`).
const (
	OpenedChosen   = "chosen"
	OpenedSystem   = "system"
	OpenedFallback = "fallback"
	OpenedNone     = "none"
)

// Result is what Open did. It never holds the URL.
type Result struct {
	Opened string
	// Reason is why the chosen browser was not used (fallback), or
	// ReasonSystemOpenerFailed (none).
	Reason string
	// ChosenReason is why the chosen browser was not used, also when the
	// system opener then failed too (none); "" when none was chosen.
	ChosenReason string
	// Install, Profile and App are what opened the link (chosen); Install
	// and Profile are also what was chosen when it fell back.
	Install string
	Profile string
	App     bool
}

// Opener opens links: Lookup finds installations, Start launches,
// Environ is the launched process's environment.
type Opener struct {
	Lookup  *SystemLookup
	Start   Starter
	Environ []string
	// Wait is Decision 7's wait (Wait when zero).
	Wait time.Duration
}

func (o *Opener) wait() time.Duration {
	if o.Wait > 0 {
		return o.Wait
	}
	return Wait
}

// Link is a link to open: its canonical form and origin (CanonicalURL),
// and the origin of the server whose choice applies ("" for --default and
// --system), which app mode needs.
type Link struct {
	URL, Origin, ServerOrigin string
}

// Open opens link as choice says (Decisions 6 to 8): the system opener
// when it is chosen; else the chosen installation, checked again now,
// with its profile checked again now, in app mode when asked and the link
// is the server's own origin. Whatever is missing or fails, the link
// opens with the system opener instead (fallback); none when that fails.
func (o *Opener) Open(choice Choice, link Link) Result {
	if choice.Install == System {
		if o.system(link.URL) {
			return Result{Opened: OpenedSystem}
		}
		return Result{Opened: OpenedNone, Reason: ReasonSystemOpenerFailed}
	}
	inst, reason := o.Lookup.Discover(choice.Install)
	if reason == "" && choice.HasProfile {
		if _, ok := o.Lookup.Profile(inst, choice.Profile); !ok {
			reason = ReasonProfileMissing
		}
	}
	app := choice.App && link.ServerOrigin != "" && link.Origin == link.ServerOrigin
	if reason == "" {
		profile := ""
		if choice.HasProfile {
			profile = choice.Profile
		}
		if Launch(o.Start, LaunchArgs(inst, profile, app, link.URL), o.Environ, o.wait()) {
			return Result{Opened: OpenedChosen, Install: inst.ID, Profile: profile, App: app}
		}
		reason = ReasonLaunchFailed
	}
	if o.system(link.URL) {
		return Result{Opened: OpenedFallback, Reason: reason, ChosenReason: reason, Install: choice.Install, Profile: choice.Profile}
	}
	return Result{Opened: OpenedNone, Reason: ReasonSystemOpenerFailed, ChosenReason: reason, Install: choice.Install, Profile: choice.Profile}
}

// system opens url with the system opener, under the same rule.
func (o *Opener) system(url string) bool {
	return Launch(o.Start, SystemOpener(o.Lookup.GOOS, url), o.Environ, o.wait())
}
