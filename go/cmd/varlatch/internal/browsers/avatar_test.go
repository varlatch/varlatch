// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// png is a file that starts with the PNG signature.
const png = "\x89PNG\r\n\x1a\n" + "rest of the picture"

// TestAvatar: a profile has an avatar only when gaia_picture_file_name is
// exactly "Google Profile Picture.png" and that file, directly in its
// directory, is a regular file (not a symlink, a fifo or a directory) of
// at most 1 MiB that starts with the PNG signature. Only 8 bytes are read.
func TestAvatar(t *testing.T) {
	const dir = "/home/u/.config/chromium"
	const picture = "Google Profile Picture.png"
	pictureEntry := `{"gaia_picture_file_name":"Google Profile Picture.png"}`
	for _, c := range []struct {
		name  string
		entry string
		setup func(f *fakeFS, at string)
		want  bool
	}{
		{"a picture", pictureEntry, func(f *fakeFS, at string) { f.file(at, png) }, true},
		{"exactly 1 MiB", pictureEntry, func(f *fakeFS, at string) { f.file(at, png+strings.Repeat("x", pictureLimit-len(png))) }, true},
		{"over 1 MiB", pictureEntry, func(f *fakeFS, at string) { f.file(at, png+strings.Repeat("x", pictureLimit-len(png)+1)) }, false},
		{"a symlink to a picture", pictureEntry, func(f *fakeFS, at string) {
			f.file("/home/u/real.png", png)
			f.link(at, "/home/u/real.png")
		}, false},
		{"a fifo", pictureEntry, func(f *fakeFS, at string) { f.nodes[at] = node{mode: fs.ModeNamedPipe | 0o644} }, false},
		{"a directory", pictureEntry, func(f *fakeFS, at string) { f.dir(at) }, false},
		{"missing", pictureEntry, func(*fakeFS, string) {}, false},
		{"wrong magic", pictureEntry, func(f *fakeFS, at string) { f.file(at, "GIF89a..") }, false},
		{"too short", pictureEntry, func(f *fakeFS, at string) { f.file(at, png[:7]) }, false},
		{"empty", pictureEntry, func(f *fakeFS, at string) { f.file(at, "") }, false},
		{"no field", `{}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"another name", `{"gaia_picture_file_name":"picture.png"}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"letter case", `{"gaia_picture_file_name":"google profile picture.png"}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"a path", `{"gaia_picture_file_name":"../Default/Google Profile Picture.png"}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"an absolute path", `{"gaia_picture_file_name":"/home/u/.config/chromium/Default/Google Profile Picture.png"}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"not a string", `{"gaia_picture_file_name":1}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"empty name", `{"gaia_picture_file_name":""}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
		{"key case", `{"GAIA_picture_file_name":"Google Profile Picture.png"}`, func(f *fakeFS, at string) { f.file(at, png) }, false},
	} {
		s, f := linuxSystem()
		f.localState(dir, `{"profile":{"info_cache":{"Default":`+c.entry+`}}}`)
		f.dir(dir + "/Default")
		at := dir + "/Default/" + picture
		c.setup(f, at)
		got := s.Profiles(Installation{ID: Chromium, DataDir: dir})
		if len(got) != 1 {
			t.Fatalf("%s: profiles %+v", c.name, got)
		}
		if want := map[bool]string{true: at, false: ""}[c.want]; got[0].Avatar != want {
			t.Errorf("%s: avatar %q, want %q", c.name, got[0].Avatar, want)
		}
		for _, n := range f.prefixReads {
			if n != 8 {
				t.Errorf("%s: read %d bytes of the picture", c.name, n)
			}
		}
	}
}

// TestAvatarEdge: Edge names the account picture "Edge Profile
// Picture.png" (seen on Windows, 2026-12-06), so an Edge profile has an
// avatar only under that name, and the Google name is an avatar only for
// the other browsers.
func TestAvatarEdge(t *testing.T) {
	const dir = "/home/u/.config/microsoft-edge"
	for _, c := range []struct {
		id, name string
		want     bool
	}{
		{Edge, "Edge Profile Picture.png", true},
		{Edge, "Google Profile Picture.png", false},
		{Chrome, "Edge Profile Picture.png", false},
		{Brave, "Google Profile Picture.png", true},
	} {
		s, f := linuxSystem()
		f.localState(dir, `{"profile":{"info_cache":{"Default":{"gaia_picture_file_name":"`+c.name+`"}}}}`)
		f.dir(dir + "/Default")
		at := dir + "/Default/" + c.name
		f.file(at, png)
		got := s.Profiles(Installation{ID: c.id, DataDir: dir})
		if len(got) != 1 {
			t.Fatalf("%s %s: profiles %+v", c.id, c.name, got)
		}
		if want := map[bool]string{true: at, false: ""}[c.want]; got[0].Avatar != want {
			t.Errorf("%s %s: avatar %q, want %q", c.id, c.name, got[0].Avatar, want)
		}
	}
}

// TestAvatarWindows: the path is joined with the platform's separator.
func TestAvatarWindows(t *testing.T) {
	s, f, _ := windowsSystem()
	dir := `C:\Users\u\AppData\Local\Chromium\User Data`
	f.localState(dir, `{"profile":{"info_cache":{"Profile 3":{"gaia_picture_file_name":"Google Profile Picture.png"}}}}`)
	f.dir(dir + `\Profile 3`)
	f.file(dir+`\Profile 3\Google Profile Picture.png`, png)
	got := s.Profiles(Installation{ID: Chromium, DataDir: dir})
	if len(got) != 1 || got[0].Avatar != dir+`\Profile 3\Google Profile Picture.png` {
		t.Errorf("profiles %+v", got)
	}
}

// TestProfileColor: profile_highlight_color when present, else
// default_avatar_fill_color; a JSON integer in the signed 32-bit range
// gives #rrggbb from its low 24 bits; anything else gives no colour.
func TestProfileColor(t *testing.T) {
	for entry, want := range map[string]string{
		`{"profile_highlight_color":-15261648}`:                                       "#172030",
		`{"default_avatar_fill_color":-14344441}`:                                     "#251f07",
		`{"profile_highlight_color":-15261648,"default_avatar_fill_color":-14344441}`: "#172030",
		`{"profile_highlight_color":0}`:                                               "#000000",
		`{"profile_highlight_color":-0}`:                                              "#000000",
		`{"profile_highlight_color":16777215}`:                                        "#ffffff",
		`{"profile_highlight_color":2147483647}`:                                      "#ffffff",
		`{"profile_highlight_color":-2147483648}`:                                     "#000000",
		`{"profile_highlight_color":-1}`:                                              "#ffffff",
		`{"profile_highlight_color":11259375}`:                                        "#abcdef",
		`{"profile_highlight_color":2147483648}`:                                      "",
		`{"profile_highlight_color":-2147483649}`:                                     "",
		`{"profile_highlight_color":99999999999999999999}`:                            "",
		`{"profile_highlight_color":1.5}`:                                             "",
		`{"profile_highlight_color":1.0}`:                                             "",
		`{"profile_highlight_color":1e3}`:                                             "",
		`{"profile_highlight_color":"-15261648"}`:                                     "",
		`{"profile_highlight_color":"#172030"}`:                                       "",
		`{"profile_highlight_color":null}`:                                            "",
		`{"profile_highlight_color":true}`:                                            "",
		`{"profile_highlight_color":[1]}`:                                             "",
		`{"profile_highlight_color":1.5,"default_avatar_fill_color":-14344441}`:       "",
		`{"default_avatar_fill_color":1.5}`:                                           "",
		`{"default_avatar_fill_color":4294967295}`:                                    "",
		`{"Profile_Highlight_Color":-15261648}`:                                       "",
		`{}`:                                                                          "",
	} {
		s, f := linuxSystem()
		dir := "/home/u/.config/chromium"
		f.localState(dir, `{"profile":{"info_cache":{"Default":`+entry+`}}}`)
		f.dir(dir + "/Default")
		got := s.Profiles(Installation{ID: Chromium, DataDir: dir})
		if len(got) != 1 || got[0].Color != want {
			t.Errorf("%s: %+v, want color %q", entry, got, want)
		}
	}
}

// TestPictureDoesNotChangeOtherFields: a picture and a colour leave the
// profile's other fields and the order unchanged.
func TestPictureDoesNotChangeOtherFields(t *testing.T) {
	s, f := linuxSystem()
	dir := "/home/u/.config/chromium"
	f.localState(dir, `{"profile":{"info_cache":{
		"Profile 1":{"name":"Work","user_name":"me@work.example","gaia_picture_file_name":"Google Profile Picture.png","profile_highlight_color":-15261648},
		"Default":{"name":"Personal"}}}}`)
	f.dir(dir + "/Default")
	f.dir(dir + "/Profile 1")
	f.file(dir+"/Profile 1/Google Profile Picture.png", png)
	want := []Profile{
		{Directory: "Default", LocalName: "Personal"},
		{Directory: "Profile 1", LocalName: "Work", Account: "me@work.example", Avatar: dir + "/Profile 1/Google Profile Picture.png", Color: "#172030"},
	}
	if got := s.Profiles(Installation{ID: Chromium, DataDir: dir}); !slices.Equal(got, want) {
		t.Errorf("profiles %+v, want %+v", got, want)
	}
}
