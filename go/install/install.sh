#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Installs Varlatch (ADR-0059 Decision 8).
#
#   curl -fsSLo install.sh https://varlatch.com/install.sh && sh install.sh
#       the varlatch CLI, for the current user, in ~/.local/bin; a first
#       install on a terminal then asks for your server's address and signs
#       in (--no-login: without it)
#   sh install.sh --server [-- <varlatch setup flags>]
#       a server, as root: varlatch and varlatchd in /usr/local/bin and the
#       varlatchd systemd unit, then varlatch setup (--no-setup: without it)
#
# Options: --version <version> (default: the release this script came
# with), --dir <directory> (the CLI's directory), --help. The release
# files always come from github.com: the downloaded varlatch checks its own
# signature, which only means something when the download itself is
# trusted, so no option or variable changes where they come from.
#
# An installation that serves this script (varlatchd's serve_cli; ADR-0058
# Decision 3) stamps its own address in ORIGIN below: the CLI then comes
# from it, and is checked the same way. Installing from an installation
# trusts it, and whoever controls its host or its address, to run code on
# this machine.
#
# What this trusts: HTTPS to github.com for the release files, which are
# checked against the release's SHA256SUMS; then, before anything is put in
# place, the downloaded varlatch checks that SHA256SUMS is signed by the
# release workflow of varlatch/varlatch for this version (Sigstore). If any
# check fails, nothing is installed. For the strongest route, download the
# files and check them with cosign first:
# https://docs.varlatch.com/operations/verify-release/
#
# Every line that runs is inside the braces below. A shell runs none of it
# until it has read the closing brace, so a copy of this file cut off in
# transfer runs nothing at all.

{
set -eu
# cd is for this script's own paths: never a directory found through CDPATH.
unset CDPATH

# The release stamps its version here; a copy that was not stamped needs
# --version.
VARLATCH_RELEASE='@VARLATCH_VERSION@'
REPOSITORY='varlatch/varlatch'
# The serving installation's address, stamped when it serves this script;
# empty in a release, which installs from github.com.
ORIGIN=''

say() { printf '%s\n' "$*"; }
stop() { printf 'varlatch install: %s\n' "$*" >&2; exit 1; }

usage() {
  say 'usage: sh install.sh [--version <version>] [--dir <directory>] [--no-login]'
  say '       sh install.sh --server [--no-setup] [--version <version>] [-- <varlatch setup flags>]'
}

# curl without ~/.curlrc (-q), HTTPS only, also after redirects (GitHub
# serves release files from another host), failing on any HTTP error. From
# an installation: its own scheme (https, or http on this machine), and no
# redirect is followed.
fetch() {
  if [ -n "$ORIGIN" ]; then
    if [ "$scheme" = http ]; then
      status=$(curl -q -sS --proto '=http' -w '%{http_code}' -o "$2" "$1") || stop "could not download $1"
    else
      status=$(curl -q -sS --proto '=https' --tlsv1.2 -w '%{http_code}' -o "$2" "$1") || stop "could not download $1"
    fi
    [ "$status" = 200 ] || stop "could not download $1 (HTTP $status; a redirect is never followed from an installation)"
    return
  fi
  curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 -o "$2" "$1" \
    || stop "could not download $1"
}

# The SHA-256 tool, chosen once (main checks one exists).
sha256() {
  case "$hasher" in
    sha256sum) sha256sum "$1" | cut -d' ' -f1 ;;
    shasum) shasum -a 256 "$1" | cut -d' ' -f1 ;;
    *) openssl dgst -sha256 -r "$1" | cut -d' ' -f1 ;;
  esac
}

# expected <name>: the one SHA-256 SHA256SUMS lists for exactly that file
# (fails otherwise).
expected() {
  awk -v name="$1" '
    length($1) == 64 && $1 ~ /^[0-9a-f]+$/ && ($2 == name || $2 == "*" name) { hash = $1; n++ }
    END { if (n == 1) print hash; else exit 1 }
  ' "$tmp/SHA256SUMS"
}

# download <name>: fetches a release file into the private directory and
# checks it against SHA256SUMS. A file cut off in transfer fails here.
download() {
  want=$(expected "$1") || stop "SHA256SUMS does not list $1 exactly once; nothing was installed"
  fetch "$base/$1" "$tmp/$1"
  [ "$(sha256 "$tmp/$1")" = "$want" ] || stop "$1 does not match SHA256SUMS; nothing was installed"
}

# verify <--file path=name>...: the downloaded CLI checks the signature on
# SHA256SUMS, and the files against it.
verify() {
  "$tmp/$cli" verify-release --version "$version" --sums "$tmp/SHA256SUMS" \
    --bundle "$tmp/SHA256SUMS.sigstore.json" "$@" \
    || stop "the release signature does not verify; nothing was installed"
}

# place <file> <target> <mode>: moves a checked file into place atomically,
# through a temporary name in the target's own directory.
place() {
  into=$(dirname "$2")
  mkdir -p "$into"
  cp "$1" "$into/.varlatch-install.$$.tmp"
  chmod "$3" "$into/.varlatch-install.$$.tmp"
  mv -f "$into/.varlatch-install.$$.tmp" "$2"
}

# same <file> <target>: the target exists and has exactly this content.
same() {
  [ -f "$2" ] && [ "$(sha256 "$1")" = "$(sha256 "$2")" ]
}

# typescript <file>: the file is the TypeScript CLI's single-file build
# (varlatch-cli-<version>.cjs), whose first lines carry its banner.
typescript() {
  [ -f "$1" ] && dd if="$1" bs=512 count=1 2>/dev/null | LC_ALL=C grep -q 'Varlatch CLI\. Copyright'
}

# compose: this host has a Compose installation (decision 11): its install
# marker or its Compose file in /srv/varlatch (compose_dir), the directory
# the operations guides use. Its host commands stay the TypeScript CLI's,
# as varlatch-ts.
compose() {
  [ -f "$compose_dir/varlatch-install.json" ] || [ -f "$compose_dir/docker-compose.yml" ]
}

# put_cli <file> <target>: puts the checked varlatch at target. A
# TypeScript CLI there is kept until the new varlatch runs from target
# (decision 11): then it is removed, both sharing one store of sign-ins
# and settings until then, or, on a host with a Compose installation, kept
# beside it as varlatch-ts. If the new one does not run, the TypeScript
# CLI is put back.
put_cli() {
  if ! typescript "$2"; then
    place "$1" "$2" 755
    return
  fi
  into=$(dirname "$2")
  if compose && [ -e "$into/varlatch-ts" ] && ! typescript "$into/varlatch-ts"; then
    stop "$into/varlatch-ts exists and is not the TypeScript CLI; move it away, then run this again (nothing was installed)"
  fi
  old=$into/.varlatch-install.$$.typescript
  cp -p "$2" "$old" || stop "could not keep a copy of the TypeScript CLI at $2; nothing was installed"
  place "$1" "$2" 755
  if ! "$2" --version >/dev/null 2>&1; then
    mv -f "$old" "$2"
    stop "the new varlatch does not run at $2; the TypeScript CLI was put back"
  fi
  if compose; then
    mv -f "$old" "$into/varlatch-ts"
    say "Kept the TypeScript CLI as $into/varlatch-ts: the Compose installation in $compose_dir needs it for its host commands (setup, upgrade, doctor, admin, move) until varlatch migrate moves it."
  else
    rm -f "$old"
    say "Replaced the TypeScript CLI at $2. Your sign-ins and settings carry over: both CLIs use the same store."
  fi
}

# resolved prints the file's path with every link on its way resolved: it
# walks the path one component at a time from / (a relative path from the
# working directory, pwd -P), following each link where it exists
# (readlink, up to 40) and taking .. from what is resolved so far. At the
# first component that does not exist (a link into a missing keg), what is
# left is appended as it is written. No cd, so no CDPATH.
resolved() {
  hb_rest=$1 hb_cur=/ hb_hops=0
  case "$hb_rest" in
    /*) ;;
    *) hb_rest=$(pwd -P)/$hb_rest ;;
  esac
  while [ -n "$hb_rest" ]; do
    case "$hb_rest" in
      */*) hb_c=${hb_rest%%/*} hb_rest=${hb_rest#*/} ;;
      *) hb_c=$hb_rest hb_rest='' ;;
    esac
    case "$hb_c" in
      '' | .) continue ;;
      ..) hb_cur=$(dirname -- "$hb_cur"); continue ;;
    esac
    if [ "$hb_cur" = / ]; then hb_next=/$hb_c; else hb_next=$hb_cur/$hb_c; fi
    if [ -L "$hb_next" ] && [ "$hb_hops" -lt 40 ]; then
      hb_link=$(readlink "$hb_next" 2>/dev/null) || hb_link=''
      if [ -n "$hb_link" ]; then
        hb_hops=$((hb_hops + 1))
        case "$hb_link" in /*) hb_cur=/ ;; esac
        if [ -n "$hb_rest" ]; then hb_rest=$hb_link/$hb_rest; else hb_rest=$hb_link; fi
        continue
      fi
    fi
    hb_cur=$hb_next
    if [ ! -e "$hb_next" ] && [ ! -L "$hb_next" ]; then
      [ -z "$hb_rest" ] || hb_cur=$hb_cur/$hb_rest
      break
    fi
  done
  printf '%s\n' "$hb_cur"
}

# A Homebrew copy is Homebrew's to update. It is told as varlatch
# self-update tells it (selfupdate.Locate): the path as given, or the path
# with every link resolved, in lower case, has /cellar/ in it or starts
# with /opt/homebrew/ or /home/linuxbrew/.linuxbrew/. And the TypeScript
# CLI's formula installed a script wrapper, which says so. Never by the
# message in a binary: every Go varlatch carries self-update's refusal.
homebrew() {
  # A link counts even when what it names is missing: one into a keg that
  # is gone is still Homebrew's.
  [ -e "$1" ] || [ -L "$1" ] || return 0
  for hb_path in "$1" "$(resolved "$1")"; do
    case "$(printf '%s' "$hb_path" | tr '[:upper:]' '[:lower:]')" in
      */cellar/* | /opt/homebrew/* | /home/linuxbrew/.linuxbrew/*)
        stop "varlatch is installed with Homebrew at $1; update it with: brew upgrade varlatch" ;;
    esac
  done
  if [ "$(head -c 2 "$1" 2>/dev/null)" = '#!' ] && grep -q 'installed with Homebrew' "$1" 2>/dev/null; then
    stop "varlatch is installed with Homebrew at $1; update it with: brew upgrade varlatch"
  fi
}

# loopback <address>: an http address of this machine, the only plain http
# one there is.
loopback() {
  case "$1" in
    http://localhost|http://localhost:[0-9]*|http://127.0.0.1|http://127.0.0.1:[0-9]*|'http://[::1]'|'http://[::1]:'[0-9]*) ;;
    *) return 1 ;;
  esac
}

# on <value>: what a variable holds turns it on: anything but nothing, 0 and
# false.
on() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    ''|0|false) return 1 ;;
  esac
}

# attended: a person is at the terminal, to see a question and answer it.
# What the script prints goes to a terminal; its input is one, or carried the
# script itself (curl ... | sh), never something a program feeds it; and
# neither a CI job nor a coding agent runs it, which can both have a terminal
# nobody reads. The agents' variables are the ones varlatch knows them by.
attended() {
  [ -t 1 ] || return 1
  # Run from a file, $0 is this script; on its input, it is the shell.
  if [ ! -t 0 ] && grep -q '^VARLATCH_RELEASE=' -- "$0" 2>/dev/null; then return 1; fi
  ( : </dev/tty ) 2>/dev/null || return 1
  if on "${CI:-}"; then return 1; fi
  case "$(printf '%s' "${VARLATCH_ASSISTED:-}" | tr '[:upper:]' '[:lower:]')" in
    1|true) return 1 ;;
    0|false) return 0 ;;
  esac
  for marker in "${CLAUDECODE:-}" "${CODEX_THREAD_ID:-}" "${CURSOR_AGENT:-}" "${COPILOT_CLI:-}" \
    "${COPILOT_AGENT:-}" "${GEMINI_CLI:-}" "${OPENCODE:-}" "${AGENT:-}" "${AI_AGENT:-}"; do
    if on "$marker"; then return 1; fi
  done
}

# no_server <varlatch>: it knows no server yet: none remembered, none signed
# in to, no VARLATCH_SERVER. It is asked from /, where no repository names
# one. No answer counts as one it knows.
no_server() {
  known=$(cd / && "$1" server --json 2>/dev/null | tr -d ' \n') || return 1
  case "$known" in *'"server":null'*) ;; *) return 1 ;; esac
  case "$known" in *'"signedIn":[]'*) ;; *) return 1 ;; esac
}

# address <answer>: prints the server's address someone typed, or fails: a
# bare domain is its https:// address, plain http is this machine's only, and
# it has no user name, path or query.
address() {
  typed=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s:/*$::')
  case "$typed" in
    *://*) ;;
    *.*) typed=https://$typed ;;
  esac
  case "$typed" in *[!][a-z0-9.:/-]*) return 1 ;; esac
  case "${typed#*://}" in *://*|*/*) return 1 ;; esac
  case "$typed" in
    https://[a-z0-9[]*) ;;
    *) loopback "$typed" || return 1 ;;
  esac
  printf '%s\n' "$typed"
}

# sign_in <varlatch>: the first sign-in, right after the first install: to
# the installation that serves this script, or to the address typed (Enter
# skips). It fails when there was none; the CLI is installed all the same.
sign_in() {
  # Ctrl-C at the question or during the sign-in skips it.
  trap 'say; next; exit 0' INT
  if [ -n "$ORIGIN" ]; then
    printf 'Sign in to %s now? [Y/n] ' "$ORIGIN"
    IFS= read -r answer </dev/tty || { say; return 1; }
    case "$answer" in [nN]*) return 1 ;; esac
    to=$ORIGIN
  else
    while :; do
      printf "Your Varlatch server's address, to sign in now (Enter to skip): "
      IFS= read -r answer </dev/tty || { say; return 1; }
      case "$answer" in *[![:space:]]*) ;; *) return 1 ;; esac
      if to=$(address "$answer"); then break; fi
      say "That does not work: give an address such as https://varlatch.example.com, without a user name or path."
    done
  fi
  "$1" login --server "$to" </dev/tty || {
    say "You are not signed in yet. varlatch is installed."
    return 1
  }
}

# next: the step that is left.
next() { say "Next: varlatch login --server ${to:-${ORIGIN:-<your Varlatch address>}}"; }

main() {
  version=$VARLATCH_RELEASE
  server=no
  setup=yes
  login=yes
  to=''
  dir=${HOME:-}/.local/bin
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || stop "--version needs a value"; version=$2; shift 2 ;;
      --dir) [ $# -ge 2 ] || stop "--dir needs a value"; dir=$2; shift 2 ;;
      --server) server=yes; shift ;;
      --no-setup) setup=no; shift ;;
      --no-login) login=no; shift ;;
      --help|-h) usage; exit 0 ;;
      --) shift; break ;;
      *) usage >&2; stop "unknown option: $1" ;;
    esac
  done
  [ "$server" = yes ] || [ $# -eq 0 ] || stop "setup flags after -- are for --server"
  [ "$setup" = yes ] || [ "$server" = yes ] || stop "--no-setup is for --server"
  [ "$login" = yes ] || [ "$server" = no ] || stop "--no-login is for the CLI alone, not --server"
  [ -z "$ORIGIN" ] || [ "$server" = no ] || stop "a server installs from github.com: use the release's install.sh (https://github.com/$REPOSITORY/releases)"
  case "$version" in
    @*) stop "this copy of install.sh is not from a release; pass --version <version>" ;;
  esac
  # A plain release version: nothing in it can change where files come from.
  case "$version" in
    ''|*[!0-9A-Za-z.-]*|.*|*..*|-*) stop "not a release version: $version" ;;
  esac
  case "$version" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) stop "not a release version: $version" ;;
  esac

  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) stop "no varlatch for $(uname -s); on Windows use install.ps1" ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) stop "no varlatch for $(uname -m) processors" ;;
  esac

  # The tests run a copy of this script with a directory here instead of /.
  root=''
  compose_dir=$root/srv/varlatch
  if [ "$server" = yes ]; then
    [ "$os" = linux ] || stop "a server needs Linux (with systemd)"
    [ "$(id -u)" = 0 ] || stop "a server install needs root: sudo sh install.sh --server"
    dir=$root/usr/local/bin
  else
    [ -n "$dir" ] || stop "set HOME or pass --dir"
  fi
  command -v curl >/dev/null 2>&1 || stop "needs curl"
  if command -v sha256sum >/dev/null 2>&1; then hasher=sha256sum
  elif command -v shasum >/dev/null 2>&1; then hasher=shasum
  elif command -v openssl >/dev/null 2>&1; then hasher=openssl
  else stop "needs sha256sum, shasum or openssl to check the downloads"
  fi

  base=https://github.com/$REPOSITORY/releases/download/v$version
  scheme=https
  if [ -n "$ORIGIN" ]; then
    case "$ORIGIN" in
      *[!][A-Za-z0-9.:/-]*) stop "$ORIGIN is not an address to install from" ;;
      https://?*) ;;
      *) loopback "$ORIGIN" || stop "$ORIGIN is neither https: nor http: on this machine"; scheme=http ;;
    esac
    base=$ORIGIN/cli/v$version
  fi
  cli=varlatch-$version-$os-$arch
  daemon=varlatchd-$version-linux-$arch

  # Private (mktemp -d is mode 0700), and removed whatever happens.
  tmp=$(mktemp -d) || stop "could not make a temporary directory"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
  fetch "$base/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS.sigstore.json"
  download "$cli"
  chmod 700 "$tmp/$cli"
  if [ "$server" = yes ]; then
    download "$daemon"
    download varlatchd.service
    chmod 700 "$tmp/$daemon"
  fi

  # The downloaded CLI must run here, be this version, and verify the
  # release signature before anything is put in place.
  reported=$("$tmp/$cli" --version 2>/dev/null) || stop "the downloaded varlatch does not run on this machine; nothing was installed"
  case "$reported" in
    "varlatch $version"|"varlatch $version "*) ;;
    *) stop "the downloaded varlatch reports '$reported', not $version; nothing was installed" ;;
  esac
  if [ "$server" = yes ]; then
    verify --file "$tmp/$cli=$cli" --file "$tmp/$daemon=$daemon" --file "$tmp/varlatchd.service=varlatchd.service"
  else
    verify --file "$tmp/$cli=$cli"
  fi

  if [ "$server" = yes ]; then
    install_server "$@"
  else
    install_cli
  fi
}

install_cli() {
  target=$dir/varlatch
  # Any varlatch here already makes this an update, not a first install.
  fresh=yes
  if [ -e "$target" ] || [ -L "$target" ] || command -v varlatch >/dev/null 2>&1; then fresh=no; fi
  homebrew "$target"
  saved_ifs=$IFS
  IFS=:
  set -f
  for entry in $PATH; do
    [ -n "$entry" ] && homebrew "$entry/varlatch"
  done
  set +f
  IFS=$saved_ifs

  if same "$tmp/$cli" "$target"; then
    say "varlatch $version is already installed at $target."
  else
    put_cli "$tmp/$cli" "$target"
    say "Installed varlatch $version at $target."
  fi
  case ":$PATH:" in
    *":$dir:"*)
      first=$(command -v varlatch 2>/dev/null || true)
      if [ -n "$first" ] && [ "$first" != "$target" ]; then
        if typescript "$first" && compose; then
          say "The TypeScript CLI comes first on your PATH: $first. The Compose installation in $compose_dir needs it for its host commands: rename it to varlatch-ts, for example: sudo mv $first $(dirname "$first")/varlatch-ts"
        else
          say "Another varlatch comes first on your PATH: $first. Remove it, or put $dir before it."
        fi
      fi ;;
    *) say "$dir is not on your PATH. Add it, for example: echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile" ;;
  esac
  if [ "$login" = yes ] && [ "$fresh" = yes ] && attended; then
    # By its full path: its directory may not be on PATH yet.
    installed=$(cd "$dir" && pwd)/varlatch
    if no_server "$installed" && sign_in "$installed"; then return; fi
  fi
  next
}

install_server() {
  unit=$root/etc/systemd/system/varlatchd.service
  changed=no
  for pair in "$cli:$dir/varlatch:755" "$daemon:$dir/varlatchd:755" "varlatchd.service:$unit:644"; do
    name=${pair%%:*}
    rest=${pair#*:}
    target=${rest%:*}
    mode=${rest##*:}
    if ! same "$tmp/$name" "$target"; then
      if [ "$name" = "$cli" ]; then
        put_cli "$tmp/$name" "$target"
      else
        place "$tmp/$name" "$target" "$mode"
      fi
      changed=yes
    fi
  done
  if [ "$changed" = yes ]; then
    say "Installed varlatch and varlatchd $version in $dir, and the varlatchd unit."
    [ -n "$root" ] || systemctl daemon-reload || stop "systemctl daemon-reload failed"
  else
    say "varlatch and varlatchd $version are already installed."
  fi
  if [ -n "$root" ]; then
    say "Next: varlatch setup"
    return
  fi
  if [ "$setup" = no ]; then
    say "Next: sudo varlatch setup"
    return
  fi
  # exec replaces this shell, so its EXIT trap would not run: the private
  # directory goes first. Setup asks its questions on the terminal, even
  # when this script was started with its input redirected.
  rm -rf "$tmp"
  trap - EXIT
  if ( : </dev/tty ) 2>/dev/null; then
    exec "$dir/varlatch" setup "$@" </dev/tty
  else
    exec "$dir/varlatch" setup "$@"
  fi
}

main "$@"
exit
}
