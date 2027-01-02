# Opening links in a chosen browser profile

The CLI opens the sign-in page for `varlatch login` and for a guided
`varlatch init`. By default it uses the system's default browser. If you
keep work and personal browser profiles apart, the passkey you need may be
saved in another profile than the one the system picks, and the sign-in
then fails. `varlatch browser` lets you choose, per server, which
browser and which profile opens that server's links.

This needs the Go CLI. The choice lives in the CLI, so the desktop apps
will use the same one once they support it.

## What can be chosen

Chromium-family browsers, installed natively:

| ID | Linux | macOS | Windows |
|---|---|---|---|
| `chrome` | `google-chrome-stable` or `google-chrome` on `PATH`; data in `~/.config/google-chrome` | `Google Chrome.app` in `/Applications`, then `~/Applications` | `chrome.exe` from App Paths (per user, then machine-wide) |
| `chromium` | `chromium` on `PATH`; data in `~/.config/chromium` | `Chromium.app` | `%LOCALAPPDATA%\Chromium\Application\chrome.exe` |
| `edge` | `microsoft-edge-stable` or `microsoft-edge` | `Microsoft Edge.app` | `msedge.exe` from App Paths |
| `brave` | `brave-browser` or `brave` | `Brave Browser.app` | `brave.exe` from App Paths |

On Linux the data directories are under `$XDG_CONFIG_HOME` when it is set.
Each ID is one browser data directory: two launchers of the same browser
(a per-user and a machine-wide Chrome, say) are one choice.

Not supported yet: Firefox and Safari, Flatpak and Snap packages, a data
directory moved with `CHROME_USER_DATA_DIR` or `CHROME_CONFIG_HOME`, and,
on macOS and Windows, a browser whose `UserDataDir` is set by a managed
policy (or whose policy the CLI cannot read). Such a browser is not
listed.

A profile is one listed in the browser's `Local State` file whose
directory is named `Default` or `Profile <n>` and exists as a real
directory. The CLI reads only the profile list and, for each profile,
its local name, the account it is signed in to, the name of its account
picture and its colour. The browser names a
signed-in profile after its account (often just the account's domain),
so two profiles can share a local name; `list` shows the account next to
it, and always the directory too. The account is shown only to you, in
`list`, and never written to a log.

## Commands

```sh
varlatch browser list [--json]
varlatch browser show (--server <url> | --default) [--json]
varlatch browser set (--server <url> | --default) <install> [--profile <directory|local-name|account>] [--app]
varlatch browser unset (--server <url> | --default)
varlatch browser open (--server <url> | --default | --system) (<url> | --url-stdin) [--json]
```

For example:

```sh
varlatch browser list
#   chrome    Default      Personal
#   chrome    Profile 1    example.com  you@example.com
#   chrome    Profile 2    example.com  ops@example.com
varlatch browser set --server https://vl.example.com chrome --profile ops@example.com
varlatch login --server https://vl.example.com
```

- `list` shows the browsers found here and their profiles.
- `set --server <url>` chooses for one server; `set --default` chooses for
  every server without a choice of its own. `<install>` is an ID from the
  table. `--profile` takes a profile's directory, or a local name or
  signed-in account that only one profile has; without it, the browser opens its last-used
  profile. `set --server <url> system` sends that server's links to the
  system's default browser, whatever the default choice says.
- `--app` opens the server's own pages (the dashboard and the sign-in
  page) in a window without tabs or address bar. Any other link opens as
  a tab.
- `unset --server <url>` makes the server follow the default choice
  again; `unset --default` removes the default choice.
- `show` prints the choice that applies to a server (or the default) and
  where it comes from: the server's own choice, the default choice, or
  nothing chosen.
- `open` opens one link. `--system` opens it in the system's default
  browser once, without changing any setting. `--url-stdin` reads the link
  from standard input, so it is not on the command line. Only `http:` and
  `https:` links without a user name or password are opened.

Logging out of a server keeps its choice. `show` and `open` always need
`--server`, `--default` or `--system`: they never fall back to the
default server.

## Listing as JSON

`varlatch browser list --json` is what the desktop apps read:

```json
{ "version": 1, "installations": [
  { "install": "chrome", "profiles": [
    { "directory": "Default", "localName": "Personal", "account": "", "color": "#251f07" },
    { "directory": "Profile 1", "localName": "Work", "account": "you@example.com",
      "avatar": "/Users/you/Library/Application Support/Google/Chrome/Profile 1/Google Profile Picture.png", "color": "#172030" }
  ] },
  { "install": "chromium", "profiles": [] }
] }
```

- `avatar` is the absolute path of the profile's account picture. It is
  given only when the browser names the picture
  `Google Profile Picture.png` (Edge: `Edge Profile Picture.png`) and
  that file, directly in the profile's directory, is a regular file (not
  a symlink) of at most 1 MiB that starts like a PNG file. The CLI never decodes, copies or caches the
  picture. A profile without an account picture has no `avatar`: the
  browser's built-in avatars are not readable files.
- `color` is the profile's colour as `#rrggbb`, from the browser's
  highlight colour, or its avatar fill colour when it has no highlight
  colour. It is absent when that value is not a whole number in the
  signed 32-bit range.

Either field is absent when it cannot be established. The plain `list`
shows neither. The picture's path is identifying data, like the account:
it appears only in `list --json`, never in `open`'s output, an error or a
log.

## When the chosen browser cannot be used

If the chosen browser is not installed in a form listed above, the
profile no longer exists, or the browser does not start, the link opens
in the system's default browser instead, and the CLI prints one line on
standard error naming the browser and profile and the command to fix the
choice. The link itself is never printed there. A sign-in prints its
link and waits for the browser as before, whatever happens.

`varlatch browser open --json` prints what happened, never the link:

```json
{ "version": 1, "opened": "chosen", "install": "chrome", "profile": "Profile 1", "app": true }
{ "version": 1, "opened": "fallback", "reason": "profile-missing" }
{ "version": 1, "opened": "none", "reason": "system-opener-failed" }
```

`opened` is `chosen`, `system` (asked for, or nothing chosen), `fallback`
or `none`. `reason` is one of `install-unknown`, `install-missing`,
`install-managed`, `policy-unreadable`, `profile-missing` and
`launch-failed`, or `system-opener-failed` with `none`. The exit status is
0 unless nothing opened.

A browser that is already running gets the link and opens it in the
chosen profile. The CLI waits up to two seconds: a browser that is still
starting after that is left running and counts as opened.

## Where the choice is stored

In `settings.json` in the CLI's configuration directory, next to the
default server:

```json
{
  "defaultServer": "https://vl.example.com",
  "browsers": {
    "default": { "install": "chromium" },
    "servers": {
      "https://vl.example.com": { "install": "chrome", "profile": "Profile 1", "app": true },
      "https://other.example.com": { "install": "system" }
    }
  }
}
```

The Go CLI locks `settings.json.lock` while it changes the file. The
TypeScript CLI does not: if both CLIs change the file at the same moment,
a browser choice can be lost (links then open in the default browser
again) or come back after `unset`. Run the `set` or `unset` again.

## Coding agents

Inside an agent-safe run and in assisted mode, every `varlatch browser`
command is refused, and so is the browser sign-in: choosing and opening a
browser is the person's, at their desktop. Assisted mode signs in with the
device sign-in, as before.
