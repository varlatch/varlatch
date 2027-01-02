// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// linuxSystem is a Linux lookup with HOME /home/u, PATH /usr/bin.
func linuxSystem() (*SystemLookup, *fakeFS) {
	f := newFS("/")
	s := &SystemLookup{GOOS: "linux", Env: mapEnv{"HOME": "/home/u", "PATH": "/usr/local/bin:/usr/bin"}, FS: f}
	return s, f
}

func ids(listed []Listed) []string {
	var out []string
	for _, l := range listed {
		out = append(out, l.ID)
	}
	return out
}

// TestLinuxTable: each installation's data directory under the XDG
// configuration directory and its launchers on PATH, in order; two
// launchers of one data directory are one installation.
func TestLinuxTable(t *testing.T) {
	s, f := linuxSystem()
	f.localState("/home/u/.config/google-chrome", twoProfiles)
	f.localState("/home/u/.config/chromium", twoProfiles)
	f.localState("/home/u/.config/microsoft-edge", twoProfiles)
	f.localState("/home/u/.config/BraveSoftware/Brave-Browser", twoProfiles)
	f.exe("/usr/bin/google-chrome", "\x7fELF")
	f.exe("/usr/bin/google-chrome-stable", "\x7fELF")
	f.exe("/usr/bin/chromium", "\x7fELF")
	f.exe("/usr/bin/microsoft-edge", "#!/bin/sh\nexec /opt/microsoft/msedge/msedge \"$@\"\n")
	f.exe("/usr/local/bin/brave", "\x7fELF")
	want := map[string]Installation{
		Chrome:   {Chrome, "/usr/bin/google-chrome-stable", "/home/u/.config/google-chrome"},
		Chromium: {Chromium, "/usr/bin/chromium", "/home/u/.config/chromium"},
		Edge:     {Edge, "/usr/bin/microsoft-edge", "/home/u/.config/microsoft-edge"},
		Brave:    {Brave, "/usr/local/bin/brave", "/home/u/.config/BraveSoftware/Brave-Browser"},
	}
	for id, w := range want {
		if got, reason := s.Discover(id); reason != "" || got != w {
			t.Errorf("%s: %+v %q, want %+v", id, got, reason, w)
		}
	}
	if got := ids(s.List()); !slices.Equal(got, IDs) {
		t.Errorf("list %v: each data directory once", got)
	}
	// The second launcher of the same data directory.
	f.remove("/usr/bin/google-chrome-stable")
	if got, _ := s.Discover(Chrome); got.Launcher != "/usr/bin/google-chrome" {
		t.Errorf("chrome's second launcher: %q", got.Launcher)
	}
	// XDG_CONFIG_HOME, when absolute.
	s.Env = mapEnv{"HOME": "/home/u", "PATH": "/usr/bin", "XDG_CONFIG_HOME": "/cfg"}
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("no Local State under XDG_CONFIG_HOME: %q", reason)
	}
	f.localState("/cfg/chromium", twoProfiles)
	if got, reason := s.Discover(Chromium); reason != "" || got.DataDir != "/cfg/chromium" {
		t.Errorf("XDG_CONFIG_HOME: %+v %q", got, reason)
	}
	s.Env = mapEnv{"HOME": "/home/u", "PATH": "/usr/bin", "XDG_CONFIG_HOME": "relative"}
	if got, _ := s.Discover(Chromium); got.DataDir != "/home/u/.config/chromium" {
		t.Errorf("a relative XDG_CONFIG_HOME is ignored: %+v", got)
	}
	// No launcher, a launcher that cannot run, a relative PATH entry.
	s.Env = mapEnv{"HOME": "/home/u", "PATH": ".:bin:/usr/bin"}
	f.exe("bin/chromium", "\x7fELF")
	f.remove("/usr/bin/chromium")
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("only a relative PATH entry has chromium: %q", reason)
	}
	f.file("/usr/bin/chromium", "\x7fELF")
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("chromium not executable: %q", reason)
	}
	if _, reason := s.Discover("firefox"); reason != ReasonInstallUnknown {
		t.Errorf("unknown id: %q", reason)
	}
}

// TestSnapLaunchers: /snap/bin/chromium is a link to /usr/bin/snap, and a
// stale native Local State does not make it look native; a script that
// runs the Snap and a chain through /var/lib/snapd do not count either,
// and the next candidate does.
func TestSnapLaunchers(t *testing.T) {
	s, f := linuxSystem()
	s.Env = mapEnv{"HOME": "/home/u", "PATH": "/snap/bin:/usr/bin"}
	f.localState("/home/u/.config/chromium", twoProfiles)
	f.dir("/home/u/.config/chromium/Default")
	f.exe("/usr/bin/snap", "\x7fELF")
	f.link("/snap/bin/chromium", "/usr/bin/snap")
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("/snap/bin/chromium -> /usr/bin/snap counted: %q", reason)
	}
	if got := ids(s.List()); len(got) != 0 {
		t.Errorf("a Snap listed: %v", got)
	}
	// A wrapper on /usr/bin that runs the Snap.
	s.Env = mapEnv{"HOME": "/home/u", "PATH": "/usr/bin"}
	f.exe("/usr/bin/chromium", "#!/bin/sh\n# transitional package\nexec /snap/bin/chromium \"$@\"\n")
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("a script that mentions snap counted: %q", reason)
	}
	f.exe("/usr/bin/chromium", "#!/bin/sh\nsnapshot_dir=/tmp\nexec /usr/lib/chromium/chromium \"$@\"\n")
	if _, reason := s.Discover(Chromium); reason != "" {
		t.Errorf("snapshot is not snap: %q", reason)
	}
	// A link chain through /var/lib/snapd.
	f.link("/usr/bin/chromium", "../lib/chromium-link")
	f.link("/usr/lib/chromium-link", "/var/lib/snapd/snap/bin/chromium")
	f.exe("/var/lib/snapd/snap/bin/chromium", "\x7fELF")
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("a chain through /var/lib/snapd counted: %q", reason)
	}
	// Chrome: a Snap-like first launcher does not count, the next one does.
	f.localState("/home/u/.config/google-chrome", twoProfiles)
	f.link("/usr/bin/google-chrome-stable", "/snap/bin/whatever")
	f.exe("/snap/bin/whatever", "\x7fELF")
	f.exe("/usr/bin/google-chrome", "\x7fELF")
	if got, reason := s.Discover(Chrome); reason != "" || got.Launcher != "/usr/bin/google-chrome" {
		t.Errorf("chrome after a Snap launcher: %+v %q", got, reason)
	}
}

// TestSnapScanReadsOnlyAPrefix: a launcher that is a large binary is
// read only up to snapScanLimit, and still counts.
func TestSnapScanReadsOnlyAPrefix(t *testing.T) {
	s, f := linuxSystem()
	s.Env = mapEnv{"HOME": "/home/u", "PATH": "/usr/bin"}
	f.localState("/home/u/.config/chromium", twoProfiles)
	f.dir("/home/u/.config/chromium/Default")
	f.exe("/usr/bin/chromium", "\x7fELF"+strings.Repeat("snap ", (snapScanLimit/5)+1024))
	if got, reason := s.Discover(Chromium); reason != "" || got.Launcher != "/usr/bin/chromium" {
		t.Errorf("a large binary launcher: %+v %q", got, reason)
	}
	if len(f.prefixReads) == 0 {
		t.Fatal("the launcher was not read through ReadPrefix")
	}
	for _, n := range f.prefixReads {
		if n > snapScanLimit {
			t.Errorf("read limit %d is over %d", n, snapScanLimit)
		}
	}
}

func macSystem() (*SystemLookup, *fakeFS, *string) {
	f := newFS("/")
	policy := new(string)
	s := &SystemLookup{GOOS: "darwin", Env: mapEnv{"HOME": "/Users/u"}, FS: f, MacPolicy: func(domain string) (bool, error) {
		switch *policy {
		case "forced:" + domain:
			return true, nil
		case "unreadable":
			return false, errors.New("osascript failed")
		}
		return false, nil
	}}
	return s, f, policy
}

// TestMacTable: the bundle in /Applications, then ~/Applications; the
// data directory under Application Support; a managed UserDataDir policy,
// or one that cannot be read, makes the installation not established,
// whatever profiles its directory (and the policy's) have.
func TestMacTable(t *testing.T) {
	s, f, policy := macSystem()
	support := "/Users/u/Library/Application Support/"
	for _, dir := range []string{"Google/Chrome", "Chromium", "Microsoft Edge", "BraveSoftware/Brave-Browser"} {
		f.localState(support+dir, twoProfiles)
		f.dir(support + dir + "/Profile 1")
	}
	f.exe("/Users/u/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "")
	f.exe("/Applications/Chromium.app/Contents/MacOS/Chromium", "")
	f.exe("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "")
	f.exe("/Users/u/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "")
	f.file("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "")
	f.exe("/Users/u/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "")
	cases := map[string]Installation{
		Chrome:   {Chrome, "/Users/u/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", support + "Google/Chrome"},
		Chromium: {Chromium, "/Applications/Chromium.app/Contents/MacOS/Chromium", support + "Chromium"},
		Edge:     {Edge, "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", support + "Microsoft Edge"},
	}
	for id, w := range cases {
		if got, reason := s.Discover(id); reason != "" || got != w {
			t.Errorf("%s: %+v %q, want %+v", id, got, reason, w)
		}
	}
	if _, reason := s.Discover(Brave); reason != ReasonInstallMissing {
		t.Errorf("brave: the first bundle that exists is not executable: %q", reason)
	}
	// A policy: Profile 1 is in the default directory and in the one the
	// policy names, and neither is used.
	f.localState("/Volumes/Managed/Chrome", twoProfiles)
	f.dir("/Volumes/Managed/Chrome/Profile 1")
	*policy = "forced:com.google.Chrome"
	if _, reason := s.Discover(Chrome); reason != ReasonInstallManaged {
		t.Errorf("forced UserDataDir: %q", reason)
	}
	if got := ids(s.List()); slices.Contains(got, Chrome) {
		t.Errorf("a managed installation listed: %v", got)
	}
	*policy = "unreadable"
	if _, reason := s.Discover(Chrome); reason != ReasonPolicyUnreadable {
		t.Errorf("unreadable policy: %q", reason)
	}
	if got := ids(s.List()); len(got) != 0 {
		t.Errorf("listed with an unreadable policy: %v", got)
	}
	r := newRecorder()
	o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
	res := o.Open(Choice{Source: SourceServer, Install: Chrome, Profile: "Profile 1", HasProfile: true}, Link{URL: "https://a.example/"})
	if res.Opened != OpenedFallback || res.Reason != ReasonPolicyUnreadable || !slices.Equal(r.programs(), []string{"open"}) {
		t.Errorf("open with an unreadable policy: %+v, ran %v", res, r.programs())
	}
	s.MacPolicy = nil
	*policy = ""
	if _, reason := s.Discover(Chromium); reason != ReasonPolicyUnreadable {
		t.Errorf("no way to read the policy: %q", reason)
	}
}

func windowsSystem() (*SystemLookup, *fakeFS, *fakeRegistry) {
	f := newFS(`\`)
	reg := newRegistry()
	s := &SystemLookup{GOOS: "windows", Env: mapEnv{"LOCALAPPDATA": `C:\Users\u\AppData\Local`}, FS: f, Registry: reg}
	return s, f, reg
}

// TestWindowsTable: App Paths under HKCU, then HKLM; Chromium's fixed
// launcher; the data directories under %LOCALAPPDATA%; a UserDataDir
// policy under HKLM or HKCU, or one that cannot be read, makes the
// installation not established.
func TestWindowsTable(t *testing.T) {
	s, f, reg := windowsSystem()
	local := `C:\Users\u\AppData\Local\`
	for _, dir := range []string{`Google\Chrome\User Data`, `Chromium\User Data`, `Microsoft\Edge\User Data`, `BraveSoftware\Brave-Browser\User Data`} {
		f.localState(local+dir, twoProfiles)
		f.dir(local + dir + `\Profile 1`)
	}
	// Chrome per user and machine-wide: one installation, HKCU's launcher.
	reg.set(HKCU, appPaths("chrome.exe"), "", local+`Google\Chrome\Application\chrome.exe`)
	reg.set(HKLM, appPaths("chrome.exe"), "", `C:\Program Files\Google\Chrome\Application\chrome.exe`)
	f.exe(local+`Google\Chrome\Application\chrome.exe`, "MZ")
	f.exe(`C:\Program Files\Google\Chrome\Application\chrome.exe`, "MZ")
	f.exe(local+`Chromium\Application\chrome.exe`, "MZ")
	reg.set(HKLM, appPaths("msedge.exe"), "", `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"`)
	f.exe(`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "MZ")
	reg.set(HKCU, appPaths("brave.exe"), "", `C:\Gone\brave.exe`)
	reg.set(HKLM, appPaths("brave.exe"), "", `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`)
	f.exe(`C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`, "MZ")
	cases := map[string]Installation{
		Chrome:   {Chrome, local + `Google\Chrome\Application\chrome.exe`, local + `Google\Chrome\User Data`},
		Chromium: {Chromium, local + `Chromium\Application\chrome.exe`, local + `Chromium\User Data`},
		Edge:     {Edge, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, local + `Microsoft\Edge\User Data`},
		Brave:    {Brave, `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`, local + `BraveSoftware\Brave-Browser\User Data`},
	}
	for id, w := range cases {
		if got, reason := s.Discover(id); reason != "" || got != w {
			t.Errorf("%s: %+v %q, want %+v", id, got, reason, w)
		}
	}
	if got := ids(s.List()); !slices.Equal(got, IDs) {
		t.Errorf("list %v", got)
	}
	if p := s.Profiles(cases[Chrome]); len(p) != 1 || p[0].Directory != "Profile 1" {
		t.Errorf("profiles %+v", p)
	}
	// Policies.
	reg.set(HKLM, `SOFTWARE\Policies\Google\Chrome`, "UserDataDir", `D:\Elsewhere`)
	f.localState(`D:\Elsewhere`, twoProfiles)
	f.dir(`D:\Elsewhere\Profile 1`)
	if _, reason := s.Discover(Chrome); reason != ReasonInstallManaged {
		t.Errorf("HKLM policy: %q", reason)
	}
	reg.set(HKCU, `SOFTWARE\Policies\Microsoft\Edge`, "UserDataDir", "${local_app_data}")
	if _, reason := s.Discover(Edge); reason != ReasonInstallManaged {
		t.Errorf("HKCU policy: %q", reason)
	}
	reg.errs[regKey(HKLM, `SOFTWARE\Policies\BraveSoftware\Brave`, "")] = errors.New("access denied")
	if _, reason := s.Discover(Brave); reason != ReasonPolicyUnreadable {
		t.Errorf("unreadable policy: %q", reason)
	}
	if got := ids(s.List()); !slices.Equal(got, []string{Chromium}) {
		t.Errorf("list with policies %v", got)
	}
	// The selected data directory removed, another installation left: the
	// link falls back, and chromium is never used in its place.
	reg.values = map[string]string{}
	reg.errs = map[string]error{}
	reg.set(HKCU, appPaths("chrome.exe"), "", local+`Google\Chrome\Application\chrome.exe`)
	f.remove(local + `Google\Chrome\User Data\Local State`)
	r := newRecorder()
	o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
	res := o.Open(Choice{Source: SourceServer, Install: Chrome, Profile: "Profile 1", HasProfile: true}, Link{URL: "https://a.example/"})
	if res.Opened != OpenedFallback || res.Reason != ReasonInstallMissing || !slices.Equal(r.programs(), []string{"rundll32.exe"}) {
		t.Errorf("removed data directory: %+v, ran %v", res, r.programs())
	}
	s.Env = mapEnv{}
	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("no LOCALAPPDATA: %q", reason)
	}
}

// TestSelectedDataDirectoryRemoved (Linux): chrome's Local State gone,
// chromium still there: the link falls back to the system opener.
func TestSelectedDataDirectoryRemoved(t *testing.T) {
	s, f := linuxSystem()
	f.localState("/home/u/.config/chromium", twoProfiles)
	f.dir("/home/u/.config/chromium/Profile 1")
	f.exe("/usr/bin/chromium", "\x7fELF")
	f.exe("/usr/bin/google-chrome", "\x7fELF")
	r := newRecorder()
	o := &Opener{Lookup: s, Start: r.start, Wait: time.Second}
	res := o.Open(Choice{Source: SourceDefault, Install: Chrome, Profile: "Profile 1", HasProfile: true}, Link{URL: "https://a.example/"})
	if res.Opened != OpenedFallback || res.Reason != ReasonInstallMissing || !slices.Equal(r.programs(), []string{"xdg-open"}) {
		t.Errorf("%+v, ran %v", res, r.programs())
	}
}
