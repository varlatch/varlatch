// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// TestProfilesAreCheckedOneByOne: only keys with a profile directory's
// form that exist as a directory (not a symlink) directly under the data
// directory; only the cached name, account, picture file name and colours
// are read.
func TestProfilesAreCheckedOneByOne(t *testing.T) {
	s, f := linuxSystem()
	dir := "/home/u/.config/chromium"
	f.exe("/usr/bin/chromium", "\x7fELF")
	f.localState(dir, `{"profile":{"info_cache":{
		"Default":{"name":"Personal","user_name":"someone@example.com"},
		"Profile 1":{"name":"Work"},
		"Profile 2":{"name":"Linked"},
		"Profile 3":{"name":"A file"},
		"Profile 4":{"name":"Gone"},
		"Profile 9999":{"name":42},
		"Profile 0":{},"Profile 01":{},"Profile 10000":{},"profile 5":{},
		"Guest Profile":{},"System Profile":{},
		"../etc":{},"Profile 1/..":{},"Profile 1\\..":{},"..":{},
		"Profile 6\u0000":{},"Profile 7\n":{},"Default --incognito":{},"--user-data-dir=/x":{}
	}},"PROFILE":{"info_cache":{"Profile 8":{}}}}`)
	for _, d := range []string{"Default", "Profile 1", "Profile 9999", "Profile 0", "Profile 01", "Profile 10000", "profile 5",
		"Guest Profile", "System Profile", "Profile 8", "Default --incognito"} {
		f.dir(dir + "/" + d)
	}
	f.link(dir+"/Profile 2", "/home/u/elsewhere")
	f.dir("/home/u/elsewhere")
	f.file(dir+"/Profile 3", "")
	inst, reason := s.Discover(Chromium)
	if reason != "" {
		t.Fatal(reason)
	}
	got := s.Profiles(inst)
	want := []Profile{{Directory: "Default", LocalName: "Personal", Account: "someone@example.com"}, {Directory: "Profile 1", LocalName: "Work"}, {Directory: "Profile 9999"}}
	if !slices.Equal(got, want) {
		t.Errorf("profiles %+v, want %+v", got, want)
	}
	for _, bad := range []string{"Profile 2", "Profile 3", "Profile 4", "Guest Profile", "../etc", "Default --incognito", ""} {
		if _, ok := s.Profile(inst, bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	// Local State that is not JSON, or has no cache: established, no profiles.
	for _, text := range []string{"", "{", `{"profile":[]}`, `{"profile":{"info_cache":"x"}}`, `[]`} {
		f.localState(dir, text)
		if _, reason := s.Discover(Chromium); reason != "" {
			t.Errorf("%q: %q", text, reason)
		}
		if p := s.Profiles(inst); len(p) != 0 {
			t.Errorf("%q: profiles %+v", text, p)
		}
	}
}

// TestMatchProfile: a directory, else a local name or an account (letter
// case ignored) exactly one profile has. Two profiles that share a local
// name are told apart by their accounts.
func TestMatchProfile(t *testing.T) {
	s, f := linuxSystem()
	dir := "/home/u/.config/google-chrome"
	f.exe("/usr/bin/google-chrome", "\x7fELF")
	f.localState(dir, `{"profile":{"info_cache":{"Default":{"name":"Work","user_name":"a@work.example"},"Profile 1":{"name":"Work","user_name":"b@work.example"},"Profile 2":{"name":"Home"},"Profile 3":{"name":"Profile 2"},"Profile 4":{"name":"Other","user_name":"a@work.example"}}}}`)
	for _, d := range []string{"Default", "Profile 1", "Profile 2", "Profile 3", "Profile 4"} {
		f.dir(dir + "/" + d)
	}
	inst, _ := s.Discover(Chrome)
	for given, want := range map[string]string{"Profile 1": "Profile 1", "Home": "Profile 2", "Profile 2": "Profile 2", "B@Work.Example": "Profile 1"} {
		if p, err := s.MatchProfile(inst, given); err != nil || p.Directory != want {
			t.Errorf("%q: %+v %v", given, p, err)
		}
	}
	if _, err := s.MatchProfile(inst, "Work"); !errors.Is(err, ErrAmbiguousProfile) {
		t.Errorf("two named Work: %v", err)
	}
	if _, err := s.MatchProfile(inst, "a@work.example"); !errors.Is(err, ErrAmbiguousProfile) {
		t.Errorf("two signed in to one account: %v", err)
	}
	if _, err := s.MatchProfile(inst, "Nobody"); !errors.Is(err, ErrNoProfile) {
		t.Errorf("no match: %v", err)
	}
	if _, err := s.MatchProfile(inst, ""); !errors.Is(err, ErrNoProfile) {
		t.Errorf("empty: %v", err)
	}
}

func parse(t *testing.T, text string) jsjson.Object {
	t.Helper()
	v, err := jsjson.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	o, _ := v.(jsjson.Object)
	return o
}

// TestResolveAndAdversarialSettings: the lookup order, "system", and
// stored values that are not what `browser set` writes: they never reach
// a launcher as flags, and the link falls back.
func TestResolveAndAdversarialSettings(t *testing.T) {
	settings := parse(t, `{"defaultServer":"https://a.example","browsers":{
		"default":{"install":"chromium","profile":"Default"},
		"servers":{
			"https://a.example":{"install":"chrome","profile":"Profile 1","app":true},
			"https://sys.example":{"install":"system"},
			"https://null.example":null,
			"https://flag.example":{"install":"chrome --remote-debugging-port=9222"},
			"https://pflag.example":{"install":"chrome","profile":"Default --incognito"},
			"https://pnum.example":{"install":"chrome","profile":1},
			"https://dots.example":{"install":"chrome","profile":"../Default"},
			"https://appstr.example":{"install":"chrome","app":"true"},
			"https://str.example":"chrome",
			"https://noinst.example":{"profile":"Default"}
		}}}`)
	cases := map[string]Choice{
		"https://a.example":      {Source: SourceServer, Install: Chrome, Profile: "Profile 1", HasProfile: true, App: true},
		"https://sys.example":    {Source: SourceServer, Install: System},
		"https://null.example":   {Source: SourceDefault, Install: Chromium, Profile: "Default", HasProfile: true},
		"https://none.example":   {Source: SourceDefault, Install: Chromium, Profile: "Default", HasProfile: true},
		"":                       {Source: SourceDefault, Install: Chromium, Profile: "Default", HasProfile: true},
		"https://flag.example":   {Source: SourceServer, Install: "chrome --remote-debugging-port=9222"},
		"https://pflag.example":  {Source: SourceServer, Install: Chrome, Profile: "Default --incognito", HasProfile: true},
		"https://pnum.example":   {Source: SourceServer, Install: Chrome, HasProfile: true},
		"https://appstr.example": {Source: SourceServer, Install: Chrome},
		"https://str.example":    {Source: SourceServer},
		"https://noinst.example": {Source: SourceServer, Profile: "Default", HasProfile: true},
		"https://dots.example":   {Source: SourceServer, Install: Chrome, Profile: "../Default", HasProfile: true},
	}
	for key, want := range cases {
		if got := Resolve(settings, key); got != want {
			t.Errorf("%q: %+v, want %+v", key, got, want)
		}
	}
	for _, text := range []string{`{}`, `{"browsers":[]}`, `{"browsers":"chrome"}`, `{"browsers":{"servers":[{"install":"chrome"}]}}`, `{"browsers":{"default":null}}`} {
		if got := Resolve(parse(t, text), "https://a.example"); got != SystemChoice {
			t.Errorf("%s: %+v", text, got)
		}
	}

	// Each adversarial choice falls back with a reason and never starts
	// a browser.
	s, f := linuxSystem()
	f.exe("/usr/bin/google-chrome", "\x7fELF")
	f.localState("/home/u/.config/google-chrome", twoProfiles)
	f.dir("/home/u/.config/google-chrome/Default")
	f.dir("/home/u/.config/google-chrome/Profile 1")
	for key, reason := range map[string]string{
		"https://flag.example":   ReasonInstallUnknown,
		"https://str.example":    ReasonInstallUnknown,
		"https://noinst.example": ReasonInstallUnknown,
		"https://pflag.example":  ReasonProfileMissing,
		"https://pnum.example":   ReasonProfileMissing,
		"https://dots.example":   ReasonProfileMissing,
	} {
		r := newRecorder()
		o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
		res := o.Open(Resolve(settings, key), Link{URL: "https://a.example/x", Origin: "https://a.example", ServerOrigin: Origin(key)})
		if res.Opened != OpenedFallback || res.Reason != reason || !slices.Equal(r.programs(), []string{"xdg-open"}) {
			t.Errorf("%s: %+v, ran %v", key, res, r.calls)
		}
	}
	// "app": "true" is not app mode.
	r := newRecorder()
	o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
	res := o.Open(Resolve(settings, "https://appstr.example"), Link{URL: "https://appstr.example/", Origin: "https://appstr.example", ServerOrigin: "https://appstr.example"})
	if res.Opened != OpenedChosen || res.App || !slices.Equal(r.calls[0], []string{"/usr/bin/google-chrome", "--user-data-dir=/home/u/.config/google-chrome", "https://appstr.example/"}) {
		t.Errorf("app as a string: %+v %v", res, r.calls)
	}
}

// TestSettingsWrites: set and unset keep every other key, and leave no
// empty browsers object behind.
func TestSettingsWrites(t *testing.T) {
	settings := parse(t, `{"defaultServer":"https://a.example","other":1}`)
	settings = WithServer(settings, "https://a.example", Entry(Chrome, "Profile 1", true))
	settings = WithDefault(settings, Entry(Chromium, "", false))
	want := `{"defaultServer":"https://a.example","other":1,"browsers":{"servers":{"https://a.example":{"install":"chrome","profile":"Profile 1","app":true}},"default":{"install":"chromium"}}}`
	if got := string(jsjson.Stringify(settings)); got != want {
		t.Errorf("got %s", got)
	}
	settings = WithServer(settings, "https://a.example", nil)
	settings = WithDefault(settings, nil)
	if got := string(jsjson.Stringify(settings)); got != `{"defaultServer":"https://a.example","other":1}` {
		t.Errorf("after unset %s", got)
	}
	// A browsers value that is not an object is replaced.
	settings = WithServer(parse(t, `{"browsers":"x"}`), "https://b.example", Entry(System, "", false))
	if got := string(jsjson.Stringify(settings)); got != `{"browsers":{"servers":{"https://b.example":{"install":"system"}}}}` {
		t.Errorf("got %s", got)
	}
}
