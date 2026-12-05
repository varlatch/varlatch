// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"slices"
	"testing"
	"time"
)

// TestCanonicalURL: Decision 6's serializer: the IDN host in ASCII, a
// Unicode path percent-encoded, the query's escapes and the fragment as
// they are; anything else refused.
func TestCanonicalURL(t *testing.T) {
	callback := "http%3A%2F%2F127.0.0.1%3A41234%2FAbC-_dEf"
	for raw, want := range map[string][2]string{
		"https://vl.example.com/enroll?callback=" + callback + "#step=2&x=%20y": {
			"https://vl.example.com/enroll?callback=" + callback + "#step=2&x=%20y", "https://vl.example.com"},
		"https://bücher.example/straße/ü?q=ä&r=%C3%A4+b#frag ü": {"", ""},
		"https://bücher.example/straße/ü?q=ä&r=%C3%A4+b#fragü": {
			"https://xn--bcher-kva.example/stra%C3%9Fe/%C3%BC?q=%C3%A4&r=%C3%A4+b#frag%C3%BC", "https://xn--bcher-kva.example"},
		"HTTPS://VL.Example.COM:443/a/../b?x='1'": {"https://vl.example.com/b?x=%271%27", "https://vl.example.com"},
		"http://vl.example.com:80/":               {"http://vl.example.com/", "http://vl.example.com"},
		"http://vl.example.com:8080":              {"http://vl.example.com:8080/", "http://vl.example.com:8080"},
		"https://[::1]:8443/p":                    {"https://[::1]:8443/p", "https://[::1]:8443"},
		"https://h.example/#":                     {"https://h.example/", "https://h.example"},
		"https://h.example/a#b#c`d":               {"https://h.example/a#b#c%60d", "https://h.example"},
		// As a browser reads them: the canonical string is what it gets.
		"https:///x":                        {"https://x/", "https://x"},
		"https://h.example\\@evil.example/": {"https://h.example/@evil.example/", "https://h.example"},
	} {
		got, origin, err := CanonicalURL(raw)
		if want[0] == "" {
			if err == nil {
				t.Errorf("%q accepted as %q", raw, got)
			}
			continue
		}
		if err != nil || got != want[0] || origin != want[1] {
			t.Errorf("%q: %q %q %v, want %q %q", raw, got, origin, err, want[0], want[1])
		}
	}
	for _, raw := range []string{
		"", "vl.example.com/x", "/enroll", "file:///etc/passwd", "javascript:alert(1)", "ftp://h.example/",
		"data:text/html,x", "chrome://settings", "https://user:pw@h.example/", "https://user@h.example/",
		"https://@h.example/", "https://h.example/a b", " https://h.example/", "https://h.example/\t",
		"https://h.example/\n", "https://h.example/\x00", "https://h.example/\u202e", "http://", "\xff",
	} {
		if got, _, err := CanonicalURL(raw); err == nil {
			t.Errorf("%q accepted as %q", raw, got)
		}
	}
}

// TestAppModeOnlyForTheServersOrigin: app mode for a link whose origin is
// the server's (default ports made equal), a tab for any other, and for
// --default and --system (no server origin).
func TestAppModeOnlyForTheServersOrigin(t *testing.T) {
	s, f := linuxSystem()
	f.exe("/usr/bin/chromium", "\x7fELF")
	f.localState("/home/u/.config/chromium", twoProfiles)
	f.dir("/home/u/.config/chromium/Profile 1")
	choice := Choice{Source: SourceServer, Install: Chromium, Profile: "Profile 1", HasProfile: true, App: true}
	for _, c := range []struct {
		server, link string
		app          bool
	}{
		{"https://vl.example.com:443", "https://VL.example.com/dashboard", true},
		{"https://vl.example.com", "https://vl.example.com:443/enroll?callback=x", true},
		{"http://vl.example.com", "https://vl.example.com/", false},
		{"https://vl.example.com", "https://vl.example.com:8443/", false},
		{"https://vl.example.com", "https://github.com/varlatch/varlatch/releases", false},
		{"", "https://vl.example.com/", false},
	} {
		canonical, origin, err := CanonicalURL(c.link)
		if err != nil {
			t.Fatal(err)
		}
		r := newRecorder()
		o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
		res := o.Open(choice, Link{URL: canonical, Origin: origin, ServerOrigin: Origin(c.server)})
		last := canonical
		if c.app {
			last = "--app=" + canonical
		}
		want := []string{"/usr/bin/chromium", "--user-data-dir=/home/u/.config/chromium", "--profile-directory=Profile 1", last}
		if res.Opened != OpenedChosen || res.App != c.app || !slices.Equal(r.calls[0], want) {
			t.Errorf("%s %s: %+v %q", c.server, c.link, res, r.calls)
		}
	}
	// No profile chosen: no --profile-directory.
	r := newRecorder()
	o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
	o.Open(Choice{Source: SourceDefault, Install: Chromium}, Link{URL: "https://a.example/"})
	if !slices.Equal(r.calls[0], []string{"/usr/bin/chromium", "--user-data-dir=/home/u/.config/chromium", "https://a.example/"}) {
		t.Errorf("no profile: %q", r.calls)
	}
}

// TestTwoSecondRule: a launcher that fails to start or exits nonzero
// within the wait failed (the system opener follows); one still running
// counts as opened; when the system opener fails too, nothing opened.
func TestTwoSecondRule(t *testing.T) {
	s, f := linuxSystem()
	f.exe("/usr/bin/chromium", "\x7fELF")
	f.localState("/home/u/.config/chromium", twoProfiles)
	choice := Choice{Source: SourceServer, Install: Chromium}
	link := Link{URL: "https://a.example/"}
	for _, c := range []struct {
		setup  func(*recorder)
		result Result
		ran    []string
	}{
		{func(r *recorder) {}, Result{Opened: OpenedChosen, Install: Chromium}, []string{"/usr/bin/chromium"}},
		{func(r *recorder) { r.hang["/usr/bin/chromium"] = true }, Result{Opened: OpenedChosen, Install: Chromium}, []string{"/usr/bin/chromium"}},
		{func(r *recorder) { r.exit["/usr/bin/chromium"] = true },
			Result{Opened: OpenedFallback, Reason: ReasonLaunchFailed, ChosenReason: ReasonLaunchFailed, Install: Chromium}, []string{"/usr/bin/chromium", "xdg-open"}},
		{func(r *recorder) { r.fail["/usr/bin/chromium"] = true; r.hang["xdg-open"] = true },
			Result{Opened: OpenedFallback, Reason: ReasonLaunchFailed, ChosenReason: ReasonLaunchFailed, Install: Chromium}, []string{"/usr/bin/chromium", "xdg-open"}},
		{func(r *recorder) { r.fail["/usr/bin/chromium"] = true; r.exit["xdg-open"] = true },
			Result{Opened: OpenedNone, Reason: ReasonSystemOpenerFailed, ChosenReason: ReasonLaunchFailed, Install: Chromium}, []string{"/usr/bin/chromium", "xdg-open"}},
	} {
		r := newRecorder()
		c.setup(r)
		o := &Opener{Lookup: s, Start: r.start, Wait: 50 * time.Millisecond}
		if got := o.Open(choice, link); got != c.result || !slices.Equal(r.programs(), c.ran) {
			t.Errorf("%+v ran %v, want %+v ran %v", got, r.programs(), c.result, c.ran)
		}
	}
	// The system opener chosen.
	r := newRecorder()
	o := &Opener{Lookup: s, Start: r.start, Wait: 50 * time.Millisecond}
	if got := o.Open(SystemChoice, link); got.Opened != OpenedSystem || !slices.Equal(r.calls[0], []string{"xdg-open", "https://a.example/"}) {
		t.Errorf("system: %+v %q", got, r.calls)
	}
	r.exit["xdg-open"] = true
	if got := o.Open(Choice{Source: SourceServer, Install: System}, link); got != (Result{Opened: OpenedNone, Reason: ReasonSystemOpenerFailed}) {
		t.Errorf("system failed: %+v", got)
	}
	for goos, want := range map[string][]string{
		"linux":   {"xdg-open", "u"},
		"darwin":  {"open", "u"},
		"windows": {"rundll32.exe", "url.dll,FileProtocolHandler", "u"},
	} {
		if got := SystemOpener(goos, "u"); !slices.Equal(got, want) {
			t.Errorf("%s: %q", goos, got)
		}
	}
}

// TestBreakawayRetry: a launch the CLI's job refuses to let break away is
// made once more without breakaway; any other failure is not retried.
func TestBreakawayRetry(t *testing.T) {
	denied := errFake("access denied")
	other := errFake("not found")
	isDenied := func(err error) bool { return err == denied }
	for _, c := range []struct {
		answers []error
		calls   []bool
		err     error
	}{
		{[]error{nil}, []bool{true}, nil},
		{[]error{denied, nil}, []bool{true, false}, nil},
		{[]error{denied, other}, []bool{true, false}, other},
		{[]error{other}, []bool{true}, other},
	} {
		var calls []bool
		err := retryWithoutBreakaway(func(breakaway bool) error {
			calls = append(calls, breakaway)
			return c.answers[len(calls)-1]
		}, isDenied)
		if err != c.err || !slices.Equal(calls, c.calls) {
			t.Errorf("%v: calls %v err %v", c.answers, calls, err)
		}
	}
}

type errFake string

func (e errFake) Error() string { return string(e) }
