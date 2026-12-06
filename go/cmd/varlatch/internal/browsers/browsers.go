// SPDX-License-Identifier: Apache-2.0

// Package browsers opens links in a chosen Chromium-family browser
// profile (ADR-0073): which installations this machine has (Decisions 1
// and 2), which of their profiles may be used (Decision 3), the URL a
// launch is given (Decision 6), and the detached launch with its fallback
// to the system opener (Decisions 7 and 8).
//
// Everything a lookup reads goes through a System: its environment, its
// filesystem, the Windows registry and the macOS preferences, each a seam,
// so every operating system's table is tested on any of them.
package browsers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// The installation IDs (Decision 1): one per user data directory per
// operating system. Commands take only these, exactly; System is the
// system opener, which a server's choice may name.
const (
	Chrome   = "chrome"
	Chromium = "chromium"
	Edge     = "edge"
	Brave    = "brave"
	System   = "system"
)

// IDs are the supported installations, in the order lists show them.
var IDs = []string{Chrome, Chromium, Edge, Brave}

// Known is whether id is one of IDs.
func Known(id string) bool { return slices.Contains(IDs, id) }

// Why a link did not open in the chosen browser (Decision 8): the reason
// in `browser open --json`, never the URL.
const (
	// ReasonInstallUnknown: the stored installation is not one of IDs.
	ReasonInstallUnknown = "install-unknown"
	// ReasonInstallMissing: no readable Local State, or no usable launcher.
	ReasonInstallMissing = "install-missing"
	// ReasonInstallManaged: a managed UserDataDir policy is set.
	ReasonInstallManaged = "install-managed"
	// ReasonPolicyUnreadable: whether such a policy is set could not be read.
	ReasonPolicyUnreadable = "policy-unreadable"
	// ReasonProfileMissing: the stored profile fails Decision 3.
	ReasonProfileMissing = "profile-missing"
	// ReasonLaunchFailed: the launcher did not start, or exited nonzero
	// within the wait.
	ReasonLaunchFailed = "launch-failed"
	// ReasonSystemOpenerFailed: the system opener failed too.
	ReasonSystemOpenerFailed = "system-opener-failed"
)

// Env is the environment a lookup reads.
type Env interface {
	LookupEnv(key string) (string, bool)
}

func getenv(env Env, key string) string {
	v, _ := env.LookupEnv(key)
	return v
}

// snapScanLimit is how much of a launcher isSnap reads to scan a script.
const snapScanLimit = 1 << 20

// FS is what a lookup reads of the filesystem.
type FS interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
	ReadFile(name string) ([]byte, error)
	// ReadPrefix reads at most n bytes from the start of the file.
	ReadPrefix(name string, n int64) ([]byte, error)
	Readlink(name string) (string, error)
}

// OSFS is the real filesystem.
type OSFS struct{}

// Lstat implements FS.
func (OSFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }

// Stat implements FS.
func (OSFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }

// ReadFile implements FS.
func (OSFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

// ReadPrefix implements FS.
func (OSFS) ReadPrefix(name string, n int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

// Readlink implements FS.
func (OSFS) Readlink(name string) (string, error) { return os.Readlink(name) }

// Root is a Windows registry root.
type Root int

// The registry roots a lookup reads.
const (
	HKCU Root = iota
	HKLM
)

// Registry is what a lookup reads of the Windows registry (the 64-bit
// view of a 64-bit CLI).
type Registry interface {
	// String is a value as a string (REG_SZ, or REG_EXPAND_SZ expanded);
	// found is false when the key or the value does not exist.
	String(root Root, key, name string) (value string, found bool, err error)
	// Exists is whether a value of any type exists; a key that does not
	// exist has none. Any other failure to tell is an error.
	Exists(root Root, key, name string) (bool, error)
}

// MacPolicy reports whether domain's UserDataDir preference is forced
// (managed), as CFPreferencesAppValueIsForced tells; an error when that
// cannot be read.
type MacPolicy func(domain string) (bool, error)

// HostLookup is the lookup of this process: the real filesystem, registry and
// preferences.
func HostLookup(env Env) *SystemLookup {
	return &SystemLookup{GOOS: runtime.GOOS, Env: env, FS: OSFS{}, Registry: hostRegistry{}, MacPolicy: hostMacPolicy}
}

// SystemLookup is where installations are looked up: an operating system
// (its table), its environment and its seams.
type SystemLookup struct {
	GOOS      string
	Env       Env
	FS        FS
	Registry  Registry
	MacPolicy MacPolicy
}

// Installation is one established installation (Decision 1): its ID, the
// launcher that starts it, and its user data directory.
type Installation struct {
	ID       string
	Launcher string
	DataDir  string
}

// Profile is one usable profile (Decision 3): its directory, the local
// name Local State caches for it ("" when it has none), and the account
// the profile is signed in to ("" when it is not signed in). Chrome names
// a signed-in profile after the account's domain or given name, so two
// profiles often share a local name; the account tells them apart
// (ADR-0073 amendment 1).
type Profile struct {
	Directory string
	LocalName string
	Account   string
	// Avatar is the absolute path of the profile's account picture when
	// it passes avatarPath's checks, else empty (ADR-0073 Amendment 2).
	// It is identifying data: only `browser list --json` shows it.
	Avatar string
	// Color is the profile's colour as #rrggbb, else empty.
	Color string
}

// Listed is an established installation and its usable profiles.
type Listed struct {
	Installation
	Profiles []Profile
}

// entry is one installation's row of Decision 2's table, for every
// operating system.
type entry struct {
	id string
	// Linux: launcher names on PATH, in order; the data directory under
	// the XDG configuration directory.
	linuxNames []string
	linuxDir   string
	// macOS: the application bundle's name (also its executable's); the
	// data directory under ~/Library/Application Support; the preferences
	// domain a managed policy is read from.
	macApp, macDir, macDomain string
	// Windows: the App Paths name ("" for Chromium, which has a fixed
	// launcher); the data directory under %LOCALAPPDATA%; the policy key.
	winAppPath, winDir, winPolicy string
}

var table = []entry{
	{
		id: Chrome, linuxNames: []string{"google-chrome-stable", "google-chrome"}, linuxDir: "google-chrome",
		macApp: "Google Chrome", macDir: "Google/Chrome", macDomain: "com.google.Chrome",
		winAppPath: "chrome.exe", winDir: `Google\Chrome\User Data`, winPolicy: `SOFTWARE\Policies\Google\Chrome`,
	},
	{
		id: Chromium, linuxNames: []string{"chromium"}, linuxDir: "chromium",
		macApp: "Chromium", macDir: "Chromium", macDomain: "org.chromium.Chromium",
		winDir: `Chromium\User Data`, winPolicy: `SOFTWARE\Policies\Chromium`,
	},
	{
		id: Edge, linuxNames: []string{"microsoft-edge-stable", "microsoft-edge"}, linuxDir: "microsoft-edge",
		macApp: "Microsoft Edge", macDir: "Microsoft Edge", macDomain: "com.microsoft.Edge",
		winAppPath: "msedge.exe", winDir: `Microsoft\Edge\User Data`, winPolicy: `SOFTWARE\Policies\Microsoft\Edge`,
	},
	{
		id: Brave, linuxNames: []string{"brave-browser", "brave"}, linuxDir: "BraveSoftware/Brave-Browser",
		macApp: "Brave Browser", macDir: "BraveSoftware/Brave-Browser", macDomain: "com.brave.Browser",
		winAppPath: "brave.exe", winDir: `BraveSoftware\Brave-Browser\User Data`, winPolicy: `SOFTWARE\Policies\BraveSoftware\Brave`,
	},
}

func tableEntry(id string) (entry, bool) {
	for _, e := range table {
		if e.id == id {
			return e, true
		}
	}
	return entry{}, false
}

// join joins path elements with the operating system's separator.
func (s *SystemLookup) join(elem ...string) string {
	if s.GOOS != "windows" {
		return path.Join(elem...)
	}
	var parts []string
	for i, e := range elem {
		if i > 0 {
			e = strings.TrimLeft(e, `\/`)
		}
		if i < len(elem)-1 {
			e = strings.TrimRight(e, `\/`)
		}
		if e != "" {
			parts = append(parts, e)
		}
	}
	return strings.Join(parts, `\`)
}

// Discover looks up installation id (Decision 2): it is established when
// its data directory has a readable Local State, the first of its launcher
// candidates that exists is executable (a Snap launcher on Linux does not
// count), and, on Windows and macOS, no managed UserDataDir policy is set
// and the CLI could read that none is. Otherwise reason says why.
func (s *SystemLookup) Discover(id string) (inst Installation, reason string) {
	e, ok := tableEntry(id)
	if !ok {
		return Installation{}, ReasonInstallUnknown
	}
	var dataDir, launcher string
	switch s.GOOS {
	case "windows":
		dataDir, launcher = s.windows(e)
	case "darwin":
		dataDir, launcher = s.darwin(e)
	default:
		dataDir, launcher = s.linux(e)
	}
	if dataDir == "" || launcher == "" {
		return Installation{}, ReasonInstallMissing
	}
	if _, err := s.FS.ReadFile(s.join(dataDir, "Local State")); err != nil {
		return Installation{}, ReasonInstallMissing
	}
	if reason := s.policy(e); reason != "" {
		return Installation{}, reason
	}
	return Installation{ID: id, Launcher: launcher, DataDir: dataDir}, ""
}

// policy is the managed UserDataDir check of Windows and macOS (Decision
// 2): "" when no such policy is set; Linux does not support it.
func (s *SystemLookup) policy(e entry) string {
	switch s.GOOS {
	case "windows":
		for _, root := range []Root{HKLM, HKCU} {
			if s.Registry == nil {
				return ReasonPolicyUnreadable
			}
			set, err := s.Registry.Exists(root, e.winPolicy, "UserDataDir")
			if err != nil {
				return ReasonPolicyUnreadable
			}
			if set {
				return ReasonInstallManaged
			}
		}
	case "darwin":
		if s.MacPolicy == nil {
			return ReasonPolicyUnreadable
		}
		forced, err := s.MacPolicy(e.macDomain)
		if err != nil {
			return ReasonPolicyUnreadable
		}
		if forced {
			return ReasonInstallManaged
		}
	}
	return ""
}

// executable is whether name is a regular file that can be run.
func (s *SystemLookup) executable(name string) bool {
	fi, err := s.FS.Stat(name)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return s.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0
}

// linux is the Linux row: the data directory under $XDG_CONFIG_HOME
// (when absolute, else ~/.config), and the first launcher name whose path
// on PATH is no Snap launcher.
func (s *SystemLookup) linux(e entry) (dataDir, launcher string) {
	config := getenv(s.Env, "XDG_CONFIG_HOME")
	if !path.IsAbs(config) {
		home := getenv(s.Env, "HOME")
		if !path.IsAbs(home) {
			return "", ""
		}
		config = path.Join(home, ".config")
	}
	dataDir = path.Join(config, e.linuxDir)
	for _, name := range e.linuxNames {
		found := s.lookPath(name)
		if found == "" {
			continue
		}
		if s.isSnap(found) {
			continue // does not count: a Snap cannot open this data directory
		}
		return dataDir, found
	}
	return dataDir, ""
}

// lookPath is the path a shell would run for name: the first executable
// regular file of that name in PATH's absolute directories (an empty or
// relative entry, the working directory, is skipped).
func (s *SystemLookup) lookPath(name string) string {
	for _, dir := range strings.Split(getenv(s.Env, "PATH"), ":") {
		if !path.IsAbs(dir) {
			continue
		}
		if p := path.Join(dir, name); s.executable(p) {
			return p
		}
	}
	return ""
}

// snapPath is whether a path is Snap's: under /snap/ or /var/lib/snapd/,
// or the Snap dispatcher itself.
func snapPath(p string) bool {
	return strings.HasPrefix(p, "/snap/") || strings.HasPrefix(p, "/var/lib/snapd/") || p == "/usr/bin/snap"
}

// snapWord is the word "snap" in a script.
var snapWord = regexp.MustCompile(`(^|[^A-Za-z0-9_])snap([^A-Za-z0-9_]|$)`)

// isSnap is Decision 2's Snap rule: the path found on PATH or any link
// in its symlink chain is Snap's, or the file it leads to is a script
// that mentions snap (a transitional wrapper).
func (s *SystemLookup) isSnap(found string) bool {
	p := found
	for hops := 0; ; hops++ {
		if snapPath(p) {
			return true
		}
		fi, err := s.FS.Lstat(p)
		if err != nil {
			return true // vanished or unreadable: not a launcher to trust
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			break
		}
		if hops >= 40 {
			return true // a loop
		}
		target, err := s.FS.Readlink(p)
		if err != nil {
			return true
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(p), target)
		}
		p = path.Clean(target)
	}
	// Only the start of the file is read: a launcher is usually the
	// browser's own binary, and only a script's text is scanned.
	data, err := s.FS.ReadPrefix(p, snapScanLimit)
	if err != nil {
		return true
	}
	return strings.HasPrefix(string(data), "#!") && snapWord.Match(data)
}

// darwin is the macOS row: the bundle's executable in /Applications,
// then ~/Applications (the first that exists must be executable), and
// the data directory under ~/Library/Application Support.
func (s *SystemLookup) darwin(e entry) (dataDir, launcher string) {
	home := getenv(s.Env, "HOME")
	if !path.IsAbs(home) {
		return "", ""
	}
	dataDir = path.Join(home, "Library", "Application Support", e.macDir)
	for _, apps := range []string{"/Applications", path.Join(home, "Applications")} {
		candidate := path.Join(apps, e.macApp+".app", "Contents", "MacOS", e.macApp)
		if _, err := s.FS.Stat(candidate); err != nil {
			continue
		}
		if s.executable(candidate) {
			return dataDir, candidate
		}
		return dataDir, ""
	}
	return dataDir, ""
}

// appPaths is the registry key of an App Paths name.
func appPaths(name string) string {
	return `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\` + name
}

// windows is the Windows row: App Paths' default value under HKCU, then
// HKLM (Chromium: its fixed path), the first that exists a regular file,
// and the data directory under %LOCALAPPDATA%.
func (s *SystemLookup) windows(e entry) (dataDir, launcher string) {
	local := getenv(s.Env, "LOCALAPPDATA")
	if !windowsAbs(local) {
		return "", ""
	}
	dataDir = s.join(local, e.winDir)
	var candidates []string
	if e.winAppPath == "" {
		candidates = []string{s.join(local, `Chromium\Application\chrome.exe`)}
	} else if s.Registry != nil {
		for _, root := range []Root{HKCU, HKLM} {
			value, found, err := s.Registry.String(root, appPaths(e.winAppPath), "")
			if err != nil || !found {
				continue
			}
			if value = strings.Trim(strings.TrimSpace(value), `"`); windowsAbs(value) {
				candidates = append(candidates, value)
			}
		}
	}
	for _, c := range candidates {
		if _, err := s.FS.Stat(c); err != nil {
			continue
		}
		if s.executable(c) {
			return dataDir, c
		}
		return dataDir, ""
	}
	return dataDir, ""
}

// windowsAbs is whether p is an absolute Windows path with a drive
// letter (C:\...).
func windowsAbs(p string) bool {
	return len(p) >= 3 && (p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// profileKey is how Chromium names the profiles people create (Decision 3).
var profileKey = regexp.MustCompile(`^(Default|Profile [1-9][0-9]{0,3})$`)

// ValidProfileName is whether dir has the form of a usable profile's
// directory (Decision 3's first rule).
func ValidProfileName(dir string) bool { return profileKey.MatchString(dir) }

// Profiles are the installation's usable profiles (Decision 3): the keys
// of Local State's profile.info_cache that have a profile directory's
// form and exist as a directory (not a symlink) directly under the data
// directory. Of each entry only its name, user_name (the signed-in
// account), gaia_picture_file_name, profile_highlight_color and
// default_avatar_fill_color are read; nothing else is read from Local
// State. Default comes first, then Profile 1, 2, ...
func (s *SystemLookup) Profiles(inst Installation) []Profile {
	data, err := s.FS.ReadFile(s.join(inst.DataDir, "Local State"))
	if err != nil {
		return nil
	}
	cache, ok := member(data, "profile", "info_cache")
	if !ok {
		return nil
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(cache, &keys) != nil {
		return nil
	}
	var out []Profile
	for key, raw := range keys {
		if !ValidProfileName(key) {
			continue
		}
		fi, err := s.FS.Lstat(s.join(inst.DataDir, key))
		if err != nil || !fi.IsDir() {
			continue
		}
		p := Profile{Directory: key}
		if name, ok := member(raw, "name"); ok {
			var text string
			if json.Unmarshal(name, &text) == nil {
				p.LocalName = text
			}
		}
		if account, ok := member(raw, "user_name"); ok {
			var text string
			if json.Unmarshal(account, &text) == nil {
				p.Account = text
			}
		}
		p.Avatar = s.avatarPath(inst, key, raw)
		p.Color = profileColor(raw)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Profile) int { return profileOrder(a.Directory) - profileOrder(b.Directory) })
	return out
}

// pictureName is the one account picture file name the CLI accepts for
// an installation: Edge names it "Edge Profile Picture.png", the other
// browsers "Google Profile Picture.png".
func pictureName(id string) string {
	if id == Edge {
		return "Edge Profile Picture.png"
	}
	return "Google Profile Picture.png"
}

// pictureLimit is the largest account picture the CLI gives.
const pictureLimit = 1 << 20

// pngSignature is the first 8 bytes of every PNG file.
const pngSignature = "\x89PNG\r\n\x1a\n"

// avatarPath is the profile's account picture (ADR-0073 Amendment 2):
// only when gaia_picture_file_name is exactly the installation's
// pictureName and that file,
// directly in the profile's directory, is a regular file (lstat, so not
// a symlink) of at most pictureLimit bytes whose first 8 bytes are the
// PNG signature. The picture is never decoded, copied or cached.
func (s *SystemLookup) avatarPath(inst Installation, key string, entry json.RawMessage) string {
	raw, ok := member(entry, "gaia_picture_file_name")
	if !ok {
		return ""
	}
	want := pictureName(inst.ID)
	var name string
	if json.Unmarshal(raw, &name) != nil || name != want {
		return ""
	}
	p := s.join(inst.DataDir, key, want)
	fi, err := s.FS.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > pictureLimit {
		return ""
	}
	head, err := s.FS.ReadPrefix(p, int64(len(pngSignature)))
	if err != nil || string(head) != pngSignature {
		return ""
	}
	return p
}

// profileColor is the profile's colour (ADR-0073 Amendment 2):
// profile_highlight_color when the entry has it, else
// default_avatar_fill_color; when that value is a JSON integer in the
// signed 32-bit range, #rrggbb from its low 24 bits (alpha dropped),
// else empty.
func profileColor(entry json.RawMessage) string {
	raw, ok := member(entry, "profile_highlight_color")
	if !ok {
		if raw, ok = member(entry, "default_avatar_fill_color"); !ok {
			return ""
		}
	}
	text := strings.TrimSpace(string(raw))
	if !jsonInteger.MatchString(text) {
		return ""
	}
	n, err := strconv.ParseInt(text, 10, 32)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("#%06x", uint32(n)&0xffffff)
}

// jsonInteger is a JSON number without a fraction or an exponent.
var jsonInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// profileOrder sorts Default first, then Profile n by n.
func profileOrder(dir string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(dir, "Profile "))
	if err != nil {
		return 0
	}
	return n
}

// member is the JSON value at the exact keys' path (encoding/json's struct
// fields would match keys case-insensitively).
func member(data []byte, keys ...string) (json.RawMessage, bool) {
	current := json.RawMessage(data)
	for _, k := range keys {
		var object map[string]json.RawMessage
		if json.Unmarshal(current, &object) != nil {
			return nil, false
		}
		next, ok := object[k]
		if !ok {
			return nil, false
		}
		current = next
	}
	return current, true
}

// Profile looks up dir among the installation's usable profiles.
func (s *SystemLookup) Profile(inst Installation, dir string) (Profile, bool) {
	if !ValidProfileName(dir) {
		return Profile{}, false
	}
	for _, p := range s.Profiles(inst) {
		if p.Directory == dir {
			return p, true
		}
	}
	return Profile{}, false
}

// List is every established installation with its usable profiles.
func (s *SystemLookup) List() []Listed {
	var out []Listed
	for _, id := range IDs {
		inst, reason := s.Discover(id)
		if reason != "" {
			continue
		}
		out = append(out, Listed{Installation: inst, Profiles: s.Profiles(inst)})
	}
	return out
}

// ErrNoProfile is MatchProfile's error when nothing matches.
var ErrNoProfile = errors.New("no such profile")

// ErrAmbiguousProfile is MatchProfile's error when a local name matches
// more than one profile.
var ErrAmbiguousProfile = errors.New("more than one profile has that name")

// MatchProfile is `browser set --profile`'s lookup (Decision 5): a usable
// profile's directory, else a local name or a signed-in account (letter
// case ignored) that exactly one usable profile has.
func (s *SystemLookup) MatchProfile(inst Installation, given string) (Profile, error) {
	profiles := s.Profiles(inst)
	for _, p := range profiles {
		if p.Directory == given {
			return p, nil
		}
	}
	var match []Profile
	for _, p := range profiles {
		if p.LocalName != "" && p.LocalName == given || p.Account != "" && strings.EqualFold(p.Account, given) {
			match = append(match, p)
		}
	}
	switch len(match) {
	case 0:
		return Profile{}, ErrNoProfile
	case 1:
		return match[0], nil
	}
	return Profile{}, ErrAmbiguousProfile
}
