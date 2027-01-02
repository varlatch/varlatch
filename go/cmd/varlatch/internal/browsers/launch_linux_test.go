// SPDX-License-Identifier: Apache-2.0

//go:build linux

package browsers

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeScript(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

func readLines(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// TestLinuxLaunch: real processes. A fake launcher records its argument
// vector: the fixed template, the sign-in link's encoded callback and its
// fragment unchanged. A fake Snap wrapper with a stale native Local State
// is never run; the link goes to the system opener instead.
func TestLinuxLaunch(t *testing.T) {
	dir := t.TempDir()
	bin, cfg := filepath.Join(dir, "bin"), filepath.Join(dir, "cfg")
	for _, d := range []string{bin, filepath.Join(cfg, "google-chrome", "Profile 1"), filepath.Join(cfg, "chromium", "Default")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeScript(t, filepath.Join(bin, "google-chrome"), "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" > '"+dir+"/chrome.argv'\n")
	writeScript(t, filepath.Join(bin, "chromium"), "#!/bin/sh\ntouch '"+dir+"/snap.ran'\nexec snap run chromium \"$@\"\n")
	writeScript(t, filepath.Join(bin, "xdg-open"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+dir+"/xdg-open.argv'\n")
	state := `{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"}}}}`
	for _, d := range []string{"google-chrome", "chromium"} {
		if err := os.WriteFile(filepath.Join(cfg, d, "Local State"), []byte(state), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin) // the system opener is found on the process's PATH
	s := &SystemLookup{GOOS: "linux", Env: mapEnv{"PATH": bin, "XDG_CONFIG_HOME": cfg, "HOME": dir}, FS: OSFS{}}
	o := &Opener{Lookup: s, Start: StartDetached, Environ: []string{"PATH=" + bin}}

	raw := "https://vl.example.com/enroll?callback=http%3A%2F%2F127.0.0.1%3A41234%2FnOnCe-_x&a=b+c#step=2%202"
	canonical, origin, err := CanonicalURL(raw)
	if err != nil || canonical != raw {
		t.Fatalf("canonical %q %v", canonical, err)
	}
	res := o.Open(Choice{Source: SourceServer, Install: Chrome, Profile: "Profile 1", HasProfile: true, App: true},
		Link{URL: canonical, Origin: origin, ServerOrigin: Origin("https://vl.example.com")})
	if res != (Result{Opened: OpenedChosen, Install: Chrome, Profile: "Profile 1", App: true}) {
		t.Fatalf("chrome: %+v", res)
	}
	want := []string{filepath.Join(bin, "google-chrome"), "--user-data-dir=" + filepath.Join(cfg, "google-chrome"), "--profile-directory=Profile 1", "--app=" + raw}
	if got := readLines(t, filepath.Join(dir, "chrome.argv")); !slices.Equal(got, want) {
		t.Errorf("argv %q\nwant %q", got, want)
	}

	if _, reason := s.Discover(Chromium); reason != ReasonInstallMissing {
		t.Errorf("the Snap wrapper counted: %q", reason)
	}
	res = o.Open(Choice{Source: SourceServer, Install: Chromium, Profile: "Default", HasProfile: true}, Link{URL: canonical, Origin: origin})
	if res.Opened != OpenedFallback || res.Reason != ReasonInstallMissing {
		t.Errorf("chromium: %+v", res)
	}
	if got := readLines(t, filepath.Join(dir, "xdg-open.argv")); !slices.Equal(got, []string{raw}) {
		t.Errorf("xdg-open got %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "snap.ran")); err == nil {
		t.Error("the Snap wrapper ran")
	}
	if got := ids(s.List()); !slices.Equal(got, []string{Chrome}) {
		t.Errorf("list %v", got)
	}
}
