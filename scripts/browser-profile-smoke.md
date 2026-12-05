# Smoke checks: opening links in a chosen browser profile

The manual checks for `varlatch browser` and the browser sign-in
(ADR-0073, "Open checks"). They start real browsers, so they run by hand on
a desktop, never in CI. Each section takes a few minutes per installation.
Record the result of every step (pass, fail, notes) in the pull request.

Build the CLI from the branch under test first (from `go/`):

```sh
go build -o "$PWD/varlatch-smoke" ./cmd/varlatch
export VL="$PWD/varlatch-smoke"
export SERVER=https://your-varlatch.example   # a server you can sign in to
```

Use a scratch configuration directory, so your own settings are not
touched:

```sh
export VARLATCH_CONFIG_DIR="$(mktemp -d)"
```

## For every supported installation (Chrome, Chromium, Edge, Brave)

Replace `chromium` and the profile names below with the installation and
profiles you test. You need two profiles in it (here `Default` and
`Profile 1`).

1. `"$VL" browser list` and `"$VL" browser list --json`: the installation
   and both profiles are listed, each with its directory and local name,
   and the account it is signed in to (if any). Profiles that share a local
   name must be told apart by their accounts.
2. `"$VL" browser set --server "$SERVER" chromium --profile "Profile 1"`
   and `"$VL" browser show --server "$SERVER" --json`: `source` is
   `server`, the profile is `Profile 1`.
3. Cold start, tab: quit the browser completely (no process left), then
   `"$VL" browser open --server "$SERVER" "$SERVER/" --json`. Expect
   `"opened": "chosen"`, and exactly one window, with one tab, in
   `Profile 1`.
4. Warm, other profile active: open a window of `Default` and leave it in
   front, then run the same command again. Expect one new tab in
   `Profile 1`'s window (not in `Default`'s), and no second browser
   process. On Linux, check with `pgrep -a chromium` (one main process
   with the same `--user-data-dir`).
5. App mode, cold and warm: `"$VL" browser set --server "$SERVER" chromium --profile "Profile 1" --app`,
   then step 3 and step 4 again. Expect `"app": true` and one window without
   tabs or address bar showing the dashboard, in `Profile 1`. Then
   `"$VL" browser open --server "$SERVER" https://github.com/varlatch/varlatch/releases --json`:
   a normal tab, `"app": false`.
6. Loopback sign-in with local network access not yet granted: in
   `Profile 1`, open the browser's site settings for `$SERVER` and reset
   its "Local network access" permission (or use a profile that never
   signed in). Then `"$VL" login --server "$SERVER"`. Expect the sign-in
   page in `Profile 1` (in an app window, because of step 5), the browser's
   local network access prompt, and after allowing it and using the
   passkey, `Issued CLI credential` in the terminal. Exactly one window or
   tab opened.
7. The default-browser escape: `"$VL" browser open --system "$SERVER/" --json`:
   `"opened": "system"`, the system's default browser.
8. Fallback: `"$VL" browser set --server "$SERVER" chromium --profile Default`,
   quit the browser, rename the `Default` profile directory away (or pick a
   profile you then delete in the browser), and run
   `"$VL" browser open --server "$SERVER" "$SERVER/" --json`. Expect
   `"opened": "fallback", "reason": "profile-missing"`, the link in the
   default browser, and one line on standard error naming `chromium` and
   `Default` but not the link. Put the directory back afterwards.
9. `--url-stdin`: `printf '%s\n' "$SERVER/" | "$VL" browser open --server "$SERVER" --url-stdin --json`:
   same result as step 3 or 4; `ps` while it runs never shows the link on
   `varlatch`'s own command line.
10. Clean up: `"$VL" browser unset --server "$SERVER"`, then
    `rm -r "$VARLATCH_CONFIG_DIR"`.

## Linux native Chromium (Arch): the flags file

The Arch launcher reads `~/.config/chromium-flags.conf` and puts the
caller's arguments after the file's; Chromium takes the last value of a
repeated switch, so the CLI's `--user-data-dir` must win.

1. Back up the flags file if you have one:
   `cp ~/.config/chromium-flags.conf ~/.config/chromium-flags.conf.bak 2>/dev/null || true`.
2. Add a line that points elsewhere:
   `printf '%s\n' '--user-data-dir=/tmp/vl-smoke-other' >> ~/.config/chromium-flags.conf`.
3. Quit Chromium, then run steps 3 and 4 above for `chromium`. Expect the
   link in your normal `~/.config/chromium` profile `Profile 1`, and no
   `/tmp/vl-smoke-other` directory created
   (`test ! -e /tmp/vl-smoke-other && echo ok`).
4. Restore the flags file:
   `mv ~/.config/chromium-flags.conf.bak ~/.config/chromium-flags.conf 2>/dev/null || sed -i '\#--user-data-dir=/tmp/vl-smoke-other#d' ~/.config/chromium-flags.conf`.

Window rules: a cold start with an explicit `--user-data-dir` can change
the window class on Linux. After step 3 of the first section, check that
your window manager's rules for the browser (Hyprland:
`hyprctl clients | grep -A3 -i chromium`, the `class:` line) still
match, and app windows (step 5) still get the rules you expect.

## macOS Chrome (Mac mini)

Running the bundle's binary with `--user-data-dir` set to the default
directory must hand the link to the running Chrome, in the given profile,
without starting a second instance.

1. Start Chrome normally (from the Dock) with `Default` in front.
2. `"$VL" browser set --server "$SERVER" chrome --profile "Profile 1"`,
   then `"$VL" browser open --server "$SERVER" "$SERVER/" --json`.
   Expect a tab in `Profile 1`, and still one Chrome in the Dock
   (`pgrep -lf 'Google Chrome$'` shows one main process).
3. Run the first section's steps 3 to 9 for `chrome`.
4. Managed policy (optional, needs `sudo`): force a value for the test with
   `sudo defaults write "/Library/Managed Preferences/com.google.Chrome" UserDataDir /tmp/vl-smoke`
   (`sudo killall cfprefsd` if the next command still says `free`). Check
   what the CLI reads:

   ```sh
   osascript -l JavaScript -e 'ObjC.import("Foundation"); function run(a) { const v = $.CFPreferencesAppValueIsForced($("UserDataDir"), $(a[0])); return v === false ? "free" : v === true ? "forced" : "unknown"; }' com.google.Chrome
   ```

   With `forced`, `"$VL" browser list` must not list `chrome`, and
   `browser open --server` must fall back with `"reason": "install-managed"`.
   Remove it afterwards:
   `sudo rm "/Library/Managed Preferences/com.google.Chrome.plist"; sudo killall cfprefsd`.
   With `unknown`, the CLI cannot tell: `chrome` is not listed either, and
   `browser open --server` falls back with `"reason": "policy-unreadable"`.
   If it never reads `forced`, skip the step and say so.

## Windows Chrome

1. A per-user install (no administrator rights: the installer from
   google.com with "install for me only", so `HKCU` App Paths), then
   separately a machine-wide one. For each, run the first section.
2. Check which launcher was used: `"$VL" browser list --json` lists
   `chrome` once whichever is installed (both share one data directory).
3. A CLI run inside a job that forbids breakaway still opens the link.
   `TestBreakawayRetryUnderAJob` (in `go/cmd/varlatch/internal/browsers`)
   puts a process in such a job and checks the retry; it runs in CI on
   Windows. To run it on the machine by hand, from `go/`:

   ```powershell
   go test -count=1 -v -run 'TestBreakaway' ./cmd/varlatch/internal/browsers/
   ```

   Expect `PASS`. A browser started from the tray surviving the tray's
   exit is the Windows tray slice's check (ADR-0073 slice 4).
