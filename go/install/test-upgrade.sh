#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# `varlatch upgrade` on a disposable machine with systemd (CI's runner VM;
# ADR-0059 step 6, slices 6.6b and 6.6c), with the unit, the users and the
# paths a host has:
#
#   sudo VARLATCH_TEST_DISPOSABLE_ROOT=1 go/install/test-upgrade.sh <build-upgrade.sh's directory>
#
# 1. The last published prerelease, installed by its own install.sh, its
#    release checked as install.sh checks it; set up, with data.
# 2. It is upgraded to the candidate (this checkout) by its own varlatch, as
#    people do it: that release's engine, its journal and its health checks.
#    First killed on the way, then restarted as by a reboot and finished by
#    the varlatch that is installed then, as an operator would.
#    Where the candidate has upgrade --rollback, a rollback to a release that
#    cannot read one's journal is refused with the steps by hand, which are
#    then taken; to a release that can, a real rollback is run (binaries only
#    and snapshot, as far as the declarations allow). Then it is upgraded
#    again, by the candidate's varlatch.
#    Then its keys are encrypted (admin kek protect, with systemd's host key: a
#    runner has no TPM), and stay so in 3 to 5. A rollback to a release that
#    cannot open them is refused; one to a release that can is run, and the
#    candidate installed again.
# 3. The candidate to a release that never serves: undone.
# 4. The candidate to the next release, killed at each step, then a restart
#    as a reboot makes it, then upgrade run again: the previous release
#    serves, or the next one, with the data, and nothing of root's is in the
#    data directory. A write between the kill and the rerun that is accepted
#    must be there after it. Where varlatchd reads the upgrade's journal at its
#    start (GATE below), it serves nothing in between; without that, a lost
#    write is said (KNOWN) and is no failure.
# 5. Where there is upgrade --rollback: the binaries alone (a change made since
#    stays), then the snapshot (a change made since is lost, and only with
#    --accept-data-loss).
# 6. Uninstalled as docs/reference/uninstall.md says: nothing is left.
# 7. The candidate on the emptied host: set up on a terminal (setupterminal,
#    which acts only on what it shows), a backup, the host emptied, setup
#    --restore with the keys encrypted, doctor; where a restored installation is held, an upgrade is
#    refused until it is resumed. Uninstalled again.
#
# It touches only a disposable machine: it refuses to start unless
# VARLATCH_TEST_DISPOSABLE_ROOT=1, as root, with nothing of a Varlatch
# installation present, and removes all it made. upgrade-systemd.yml runs it on
# GitHub-hosted runners only. It downloads the published prerelease from
# GitHub, and nothing else leaves the machine.
#
# shellcheck disable=SC2329,SC2016 # what check and must call; what another sh expands
set -eu

[ "${VARLATCH_TEST_DISPOSABLE_ROOT:-}" = 1 ] || {
  echo "refusing: set VARLATCH_TEST_DISPOSABLE_ROOT=1, on a disposable machine only" >&2
  exit 2
}
[ "$(id -u)" = 0 ] || { echo "refusing: needs root" >&2; exit 2; }
built=${1:-}
for f in bin/fakegithub bin/enrollpasskey bin/setupterminal from/varlatch versions; do
  [ -f "$built/$f" ] || { echo "refusing: no $f in '$built' (build-upgrade.sh makes it)" >&2; exit 2; }
done
built=$(cd "$built" && pwd)
unit=$(cd "$(dirname "$0")" && pwd)/varlatchd.service
[ -f "$unit" ] || { echo "refusing: no $unit" >&2; exit 2; }
FROM='' CANDIDATE='' NEXT='' UNSAFE='' BROKEN=''
# shellcheck source=/dev/null
. "$built/versions"

# The published prerelease to start from: its install.sh's hash (in its signed
# SHA256SUMS; install.sh checks the rest itself), and what that release can do:
#   FROM_JOURNAL   reads format 2 upgrade journals and keeps root-only snapshots
#   FROM_ROLLBACK  can be rolled back to with varlatch upgrade --rollback
#   FROM_HELD      holds varlatchd while an upgrade is not over, and after a restore
#   FROM_KEYS      opens encrypted keys (since 0.66.0)
FROM_KEYS=0
case "$FROM" in
  0.50.0-rc.2) FROM_INSTALL=82ca234af771ada287d7074077afc759d3204180665edb6765ed087dd6068ed7 FROM_JOURNAL=0 FROM_ROLLBACK=0 FROM_HELD=0 ;;
  0.50.0-rc.3) FROM_INSTALL=d232caa78826a42f7b90a6ef1127fe008eff5f89412a8662d4cd50c7124927fe FROM_JOURNAL=0 FROM_ROLLBACK=0 FROM_HELD=0 ;;
  0.50.0-rc.4) FROM_INSTALL=520401ca796edc0677f1fd636064861df39e67a52f86780de325dfdcbe7d471d FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.50.0) FROM_INSTALL=c85d78e5fbb908a1aa525d0389defc8280a5b9bdfddb771a8a7b2f58f7c98784 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.50.2) FROM_INSTALL=25d19d4703c75dadd46bfda792c5b918edf8cc424b17a84958a4f4ca646fbc55 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.51.0) FROM_INSTALL=a6dd39fc905f2bcdb2587b7d8d99340459b6d0462b7e8d68e50741cb05508e46 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.52.0) FROM_INSTALL=fe6f0ee6f9671d41d07af76e4b8c1992e63e114ce4fe7c3d75c32919f485b064 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.53.0) FROM_INSTALL=3d62691d058092600e6ddf354205f95413045c1dc4b9c6227e7371f3d926f37f FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.54.1) FROM_INSTALL=88988f132704c08020e43c41169ab8fd1f9c2f555ef6924471bef15029ae693a FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.55.0) FROM_INSTALL=e79f85c6923e828dc83349baf61bc1ddc5925f4a5c4ad04c2bff7a7bddc92fd6 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.56.0) FROM_INSTALL=01c90a9f0ea957ab8447d5a2b2b28be0f4cf16ae50e6c0b13dd6bdd666da930d FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.57.0) FROM_INSTALL=f7026b266dd5ecc76ea3cced7d2cb75bd624df96d046e023afbf951b6a70629b FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.58.0) FROM_INSTALL=8da501b50d74c74fd3c7197ff6641be1d00c674530b9c2cad09d8e24deeab47d FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.59.0) FROM_INSTALL=b859a4b07de3e4f152deb53d0e6ab0b5a2d86315d7e2bafc439ff785a1ccd72e FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.60.0) FROM_INSTALL=d67672b7550162ffc34196808185496b9c28f235d00abe5a46de56316586f694 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.61.0) FROM_INSTALL=d94dad422c55cd98f73b9744951ab4d7674a672bf282bf7c8f4b52ae1e0d1018 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.62.0) FROM_INSTALL=6324aa604d096588390ba138c0dd894104824eb9156a80bcabdfd09badd51351 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.63.0) FROM_INSTALL=66c64889abb191404a644a8e269bfe51e65a2bbe7b33c44905d23f01717d8ef2 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.63.1) FROM_INSTALL=f7279eb8d6b2280545ff8f2817b4ff47d3ac241f48e1d2d138dd5745f9cfb20e FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.64.0) FROM_INSTALL=795096e7155150375da7660df7c0f010ec29d6cdbd0f72c117e76db222bd16d9 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.64.1) FROM_INSTALL=46b2778877e19f927d99e0373ba08d24a42784b78d59a48ef4175311d4e26ea2 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.65.0) FROM_INSTALL=2d3166b23768256b1e51895dc2a147b32d7143b5899edc477b7a5994dd651e38 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 ;;
  0.66.0) FROM_INSTALL=6f56ce6592de7727d69738e863fde35f507d741e29390ed2ff498f56077cba6d FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.67.0) FROM_INSTALL=0f0457bee67d35fb75ac69632fcab11095032def9f8a689ac4082203be1f0289 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.68.0) FROM_INSTALL=285f722e99bf7ec13882d5cf3afd1a01ce6fca34950b8eaa0288c8ebf9901172 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.69.0) FROM_INSTALL=55f385ffbad9711405f3259508fec2a599d454f30f888661ac110e29222e068f FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.70.0) FROM_INSTALL=cef172db4c4227269d5c059e7c14d0d7a5515ad47f95937077acb9d9741d3745 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.71.0) FROM_INSTALL=967e639c9aed3742df385eac6f88a4c970b0f3ee507fab9e37f4f1e8afad45f9 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.72.0) FROM_INSTALL=dd9a98c2586611b802375fc226d6e2d0adc7e6cad895ca2eb58cf316c7d00fec FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.73.0) FROM_INSTALL=1060fd18eb466004a70423261c714cd5f7335f9fd66023d352d81d59459188a3 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.74.0) FROM_INSTALL=86d09d75d324d30e3cf201dc98d5d7b5cc0586ec193b4c96118f0b091625cc75 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.75.0) FROM_INSTALL=6ffdb166b4d773e69301f5c56af2040448684d72521261776a8b7ffa84638258 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.76.0) FROM_INSTALL=4ad8af77c619b1455d64658a2fc2ceb80cd50bccc48a16c79e641de3786f8215 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.76.1) FROM_INSTALL=bf20e777528d0a9ef7d3fff93d0dfbdfa060ad42bebaf35687c06aca352e8539 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.76.2) FROM_INSTALL=2632f7f1103237e8a2338ce8e9f4775e55064fac3c68d737455eb7f1c6c16abb FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.76.3) FROM_INSTALL=3fec230b38cbb5d44ade3ad4b21ca9cc9975003b5dff4ce8b6743335939d38b8 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  0.76.4) FROM_INSTALL=a50eb0f559e263071a3019691ef6500b3b445e48036b36f5f3b29adac24d0d71 FROM_JOURNAL=1 FROM_ROLLBACK=1 FROM_HELD=1 FROM_KEYS=1 ;;
  *) echo "refusing: this script has no hash of $FROM's install.sh" >&2; exit 2 ;;
esac
# The same for an upgrade from $FROM with the candidate's varlatch, run from
# elsewhere. When FROM_JOURNAL=0, the new varlatch is installed before anything
# is written down (tested in from-new-first); when FROM_JOURNAL=1, it is
# installed after keeping the original database (also tested in from-new-first).
# Finished by "checked" alone.
FROM_KILLS="verified snapshot stopping stop:done stopped prepared data:keep-original:link:varlatch.db kept install:$CANDIDATE:varlatchd installed data:swap:rename:varlatch.db swapped start:$CANDIDATE started"
# Whether the candidate's varlatchd refuses to serve while an upgrade is not
# over (its journal says it may be half done).
GATE=${VARLATCH_TEST_UPGRADE_GATE:-1}
# The steps at which an upgrade is killed, in order (upgrade.go's crash points);
# from the last on it is finished, before it undone.
KILLS="verified snapshot stopping stop:done stopped prepared data:keep-original:link:varlatch.db kept install:$NEXT:varlatchd install:$NEXT:varlatch installed data:swap:rename:varlatch.db swapped start:$NEXT started checked"
# And in an undo, of a release that never serves; from the second on it may
# have put the files back, which is not done twice.
UNDOS="undo:stopped data:put-back:rename:varlatch.db undo:files-back install:$NEXT:varlatchd undo:binaries-back start:$NEXT undo:checked undone"

LEFT='/etc/varlatch /var/lib/varlatch /var/lib/private/varlatch /etc/systemd/system/varlatchd.service /etc/systemd/system/varlatchd.service.d /usr/local/bin/varlatchd /usr/local/bin/varlatch /usr/local/lib/varlatch'
# Nothing of it is there (what is is in $there).
host_is_empty() {
  there=''
  for p in $LEFT; do
    if [ -e "$p" ] || [ -L "$p" ]; then there="$there $p"; fi
  done
  if id varlatch >/dev/null 2>&1; then there="$there user:varlatch"; fi
  if getent group varlatch >/dev/null 2>&1; then there="$there group:varlatch"; fi
  [ -z "$there" ]
}
if ! host_is_empty; then
  echo "refusing: this machine has$there" >&2
  exit 2
fi

# A hosted runner's image lets everybody write in /usr/local/bin, where varlatch
# upgrade neither runs nor keeps a binary as root (it refuses, and says chmod
# go-w). A host is not like that.
for d in /usr /usr/local /usr/local/bin /usr/local/lib; do
  if [ -n "$(find "$d" -maxdepth 0 -perm /022)" ]; then
    echo "      $d was $(stat -c '%a' "$d"): chmod go-w"
    chmod go-w "$d"
  fi
done

work=$(mktemp -d)
chmod 700 "$work"
mkdir -m 700 "$work/home" "$work/repo" "$work/source" "$work/saved"
github=''

teardown() {
  systemctl disable --now varlatchd.service >/dev/null 2>&1 || true
  systemctl reset-failed varlatchd.service >/dev/null 2>&1 || true
  rm -rf /etc/varlatch /var/lib/varlatch /var/lib/private/varlatch /etc/systemd/system/varlatchd.service.d
  userdel varlatch >/dev/null 2>&1 || true
  groupdel varlatch >/dev/null 2>&1 || true
}
cleanup() {
  trap '' HUP INT TERM
  teardown
  if [ -n "$github" ]; then kill "$github" 2>/dev/null || true; fi
  rm -f /etc/systemd/system/varlatchd.service /usr/local/bin/varlatchd /usr/local/bin/varlatch
  rm -rf /usr/local/lib/varlatch "$work"
  systemctl daemon-reload || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

failures=0
fail() { echo "FAIL  $*" >&2; failures=$((failures + 1)); }
pass() { echo "PASS  $*"; }
check() { # <what> <command...>: it holds
  what=$1
  shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}
finish() {
  if [ "$failures" -gt 0 ]; then
    echo "$failures checks failed" >&2
    exit 1
  fi
  echo "every check passed"
  exit 0
}
# must <what> <command...>: the rest needs it.
must() {
  check "$@"
  if [ "$failures" -gt 0 ]; then finish; fi
}

CONF=/etc/varlatch/varlatchd.conf URL=http://127.0.0.1:8686
VARLATCH=/usr/local/bin/varlatch VARLATCHD=/usr/local/bin/varlatchd
# The client is the candidate's, whatever the host runs, with its own home.
client_bin=$built/releases/$CANDIDATE/$(cd "$built/releases/$CANDIDATE" && echo varlatch-*)
chmod 755 "$client_bin"
# It waits out a 503 by itself, for longer than a check here.
client() { (cd "$work/repo" && HOME="$work/home" VARLATCH_TOKEN="$(cat "$work/token")" timeout 10 "$client_bin" "$@"); }

# --- what must hold of the host ---

ready() {
  for _ in $(seq 1 60); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' "$URL/readyz" || true)" = 200 ]; then return 0; fi
    sleep 1
  done
  return 1
}
not_answering() { [ "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$URL/readyz" || true)" != 200 ]; }
# The release installed, and the one that answers.
serves() {
  ready && [ "$("$VARLATCHD" --version)" = "varlatchd $1" ] && [ "$("$VARLATCH" --version)" = "varlatch $1" ] &&
    curl -s "$URL/v1/meta" | grep -qF "\"serverVersion\":\"$1\"" && [ "$(systemctl is-active varlatchd.service)" = active ]
}
# What a run gives a command for an item: its value, or absent. Nothing when
# the run itself fails.
value() { client run -e development -- sh -c 'printenv "$1" || echo absent' sh "$1" 2>/dev/null || true; }
has() { [ "$(value "$1")" = "value-of-$1" ]; }
has_not() { [ "$(value "$1")" = absent ]; }
put() { printf 'value-of-%s' "$1" | client values set "$1" --stdin -e development >/dev/null 2>&1; }
# Of the journal's own members: a rollback's has the upgrade's in it.
journal_says() { grep -q "^  \"state\": *\"$1\"" /etc/varlatch/upgrade.json 2>/dev/null; }
not_in_progress() { ! journal_says in-progress; }
journal_step() { sed -n 's/^  "step": *"\([^"]*\)".*/\1/p' /etc/varlatch/upgrade.json 2>/dev/null; }
# varlatchd runs as varlatch: a file of root's in its directory is one it may
# not be able to open.
data_is_varlatchs() { [ -z "$(find /var/lib/varlatch ! -user varlatch -print -quit)" ]; }
# The installation's key files end in $cred: '' or, once encrypted, .cred. Then
# no plain one is left.
cred=''
keys_are_roots() {
  [ "$(stat -c '%a %U:%G' "/etc/varlatch/root-kek$cred" "/etc/varlatch/backup-key$cred" | sort -u)" = '600 root:root' ] || return 1
  [ -z "$cred" ] || { [ ! -e /etc/varlatch/root-kek ] && [ ! -e /etc/varlatch/backup-key ]; }
}
# The plain keys, for no_key_in once the installation has none.
save_keys() { cp /etc/varlatch/root-kek /etc/varlatch/backup-key "$work/saved/"; }
says() { grep -qF -- "$2" "$work/$1.out" && return 0; tail -n 8 "$work/$1.out" >&2; return 1; }
no_key_in() {
  dir=/etc/varlatch
  if [ -n "$cred" ]; then dir="$work/saved"; fi
  for k in "$dir/root-kek" "$dir/backup-key"; do
    [ -s "$k" ] || return 1
    if grep -qF -- "$(tr -d '\n' <"$k")" "$@" 2>/dev/null; then return 1; fi
  done
}
doctor() { "$VARLATCH" doctor --config "$CONF" >"$work/doctor.txt" 2>&1 || { cat "$work/doctor.txt" >&2; return 1; }; }
has_hold() { "$client_bin" admin --help 2>/dev/null | grep -q 'restore resume'; }
held() { curl -s "$URL/readyz" | grep -q '"held": *true' && "$VARLATCHD" admin restore status --config "$CONF" >"$work/hold.txt" 2>&1; }
not_held() { ready && ! curl -s "$URL/readyz" | grep -q '"held": *true'; }
has_rollback() { "$client_bin" upgrade --help 2>/dev/null | grep -q -- --rollback; }

# upgrade <name> <binary> <arguments...>: its output in $work/<name>.out, its
# status in $status.
upgrade() {
  into=$1 binary=$2
  shift 2
  set +e
  HOME="$work/home" VARLATCH_TEST_SELFUPDATE_SOURCE="$work/source/source.json" "$binary" upgrade "$@" </dev/null >"$work/$into.out" 2>&1
  status=$?
  set -e
}
upgraded() { # <name> <release>: the last upgrade ended so
  if [ "$status" != 0 ]; then tail -n 8 "$work/$1.out" >&2; fi
  check "$1: exits 0" [ "$status" = 0 ]
  check "$1: $2 serves" serves "$2"
  check "$1: the journal says done" journal_says "done"
  check "$1: the data directory is varlatch's" data_is_varlatchs
  check "$1: the keys are root's" keys_are_roots
}

# As a reboot finds the host: varlatchd killed, then started by its unit.
restarted() {
  systemctl kill -s KILL varlatchd.service >/dev/null 2>&1 || true
  systemctl stop varlatchd.service >/dev/null 2>&1 || true
  systemctl reset-failed varlatchd.service >/dev/null 2>&1 || true
  systemctl start varlatchd.service >/dev/null 2>&1 || true
}

# --- installing and setting up ---

setup_flags="--backups host --accept-slow-disk --attest --admin-wait 0s --admin-link-out $work/link --root-kek-out $work/root-kek --backup-key-out $work/backup-key"
# set_up <command...>: run until it is done, the passkey enrolled when it asks.
set_up() {
  for _ in 1 2 3; do
    set +e
    # shellcheck disable=SC2086 # flags, split on purpose
    "$@" --ingress localhost $setup_flags </dev/null >>"$work/setup.out" 2>&1
    status=$?
    set -e
    [ "$status" = 75 ] && [ -f "$work/link" ] || break
    "$built/bin/enrollpasskey" -link-file "$work/link" -connect "$URL" >/dev/null || return 1
    # A rerun is setup's own, not install.sh's.
    set -- "$VARLATCH" setup
  done
  if [ "$status" != 0 ]; then tail -n 8 "$work/setup.out" >&2; return 1; fi
}
# A CLI credential of the administrator's, and the project the data is in.
sign_in() {
  admin=$("$VARLATCHD" admin bootstrap-status --config "$CONF" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
  (umask 077; "$VARLATCHD" admin recover --identity "$admin" --cli-credential --config "$CONF" 2>/dev/null | tail -n 1 >"$work/token")
  grep -q '^vlt_' "$work/token"
}
make_data() {
  printf 'organization = "acme"\nproject = "web"\nserver = "%s"\ndefault_environment = "development"\n' "$URL" >"$work/repo/varlatch.toml"
  client org create acme --server "$URL" >/dev/null && client project create web --org acme --server "$URL" >/dev/null &&
    client env-create development --tier development >/dev/null && put FIRST
}
# As docs/reference/uninstall.md says.
uninstall() {
  systemctl disable --now varlatchd >/dev/null 2>&1
  rm /etc/systemd/system/varlatchd.service
  rm -rf /etc/systemd/system/varlatchd.service.d
  systemctl daemon-reload
  rm -r /etc/varlatch /var/lib/varlatch
  rm -rf /usr/local/lib/varlatch
  rm /usr/local/bin/varlatch /usr/local/bin/varlatchd
  userdel varlatch
}

"$built/bin/fakegithub" -releases "$built/releases" -source "$work/source" >"$work/github.out" 2>"$work/github.err" &
github=$!
for _ in $(seq 1 50); do grep -q serving "$work/github.out" && break; sleep 0.1; done
must "the releases are served" [ -s "$work/source/source.json" ]

# --- 1. the published prerelease ---

curl -fsSL --retry 5 -o "$work/install.sh" "https://github.com/varlatch/varlatch/releases/download/v$FROM/install.sh"
must "$FROM's install.sh is the published one" [ "$(sha256sum "$work/install.sh" | cut -d' ' -f1)" = "$FROM_INSTALL" ]
install_from() {
  rm -f "$work/link" "$work/root-kek" "$work/backup-key"
  must "$FROM: installed by its install.sh and set up" set_up sh "$work/install.sh" --server --
  must "$FROM serves" serves "$FROM"
  must "$FROM: a CLI credential" sign_in
  must "$FROM: data" make_data
  must "$FROM: the data is read back" has FIRST
}
install_from

# --- 2. to the candidate ---

# past <step>: an upgrade is under way, its journal at that step or further
# (the step is in $at).
past() {
  journal_says in-progress || return 1
  at=$(journal_step || true)
  seen=no
  for s in verified snapshot stopping stopped prepared kept installed swapped started checked; do
    if [ "$s" = "$1" ]; then seen=yes; fi
    if [ "$seen $s" = "yes $at" ]; then return 0; fi
  done
  return 1
}
# held_mid_upgrade <name> <step>: from stopping on, a varlatchd that reads the
# journal serves nothing until the upgrade or rollback is over.
held_mid_upgrade() {
  case "$2" in
    stopping | stopped | prepared | kept | installed | swapped | started | checked)
      if [ "$("$VARLATCHD" --version)" = "varlatchd $FROM" ]; then
        [ "$FROM_HELD" = 1 ] || return 0
      else
        [ "$GATE" = 1 ] || return 0
      fi
      check "$1: varlatchd serves nothing until the upgrade is over" not_answering
      ;;
  esac
}
# killed_from <point> [binary]: an upgrade from $FROM by the candidate's
# varlatch (at $tool), killed there, then the installed varlatch.
killed_from() {
  point=$1
  name=from-new-$(echo "$point" | tr ':' '-')
  export VARLATCH_TEST_UPGRADE_KILL="$point"
  upgrade "$name" "${2:-$tool}" "$CANDIDATE" --yes --accept-not-rollback-safe
  unset VARLATCH_TEST_UPGRADE_KILL
  case "$point" in
    data:*) check "$name: killed there" [ "$status" = 1 ] ;;
    *) check "$name: killed there" [ "$status" = 137 ] ;;
  esac
  check "$name: the journal says in progress" journal_says in-progress
  at=$(journal_step)
  echo "      at $at, $("$VARLATCH" --version), $("$VARLATCHD" --version) installed"
  restarted
  case "$at" in
    verified | snapshot) check "$name: $FROM still answers before the stop" ready ;;
    *) held_mid_upgrade "$name" "$at" ;;
  esac
  upgrade "$name-again" "$VARLATCH"
  if [ "$status" != 0 ]; then tail -n 8 "$work/$name-again.out" >&2; fi
  check "$name: finished by the installed varlatch: it exits 0" [ "$status" = 0 ]
  if [ "$point" = checked ]; then
    check "$name: finished: $CANDIDATE serves" serves "$CANDIDATE"
    check "$name: the journal says done" journal_says "done"
  else
    check "$name: undone: $FROM serves" serves "$FROM"
    if [ "$FROM_JOURNAL" = 1 ]; then
      check "$name: the journal says undone" journal_says undone
    else
      # One $FROM's varlatch cannot read is not left in its way.
      check "$name: the journal is aside" [ ! -e /etc/varlatch/upgrade.json ]
      # shellcheck disable=SC2012 # its own names
      check "$name: it says undone" grep -q '^  "state": *"undone"' "$(ls -t /etc/varlatch/upgrade-*.json | head -n 1)"
    fi
  fi
  check "$name: the data is there" has FIRST
  check "$name: the data directory is varlatch's" data_is_varlatchs
  check "$name: the keys are root's" keys_are_roots
  check "$name: varlatch doctor passes" doctor
  if [ "$failures" -gt 0 ]; then finish; fi
}
# Beside the installed varlatchd. $FROM's own engine, and not the candidate's.
tool=/usr/local/bin/varlatch-upgrade-test
trap 'rm -f "$tool"; cleanup' EXIT
install -m 755 "$built/from/varlatch" "$tool"
must "to-candidate: upgraded by $FROM's varlatch" [ "$("$tool" --version)" = "varlatch $FROM" ]
# It has no crash points: it is killed once its journal is at a step, which
# it may have gone on from meanwhile.
for step in stopped swapped started; do
  name=from-kill-$step
  HOME="$work/home" VARLATCH_TEST_SELFUPDATE_SOURCE="$work/source/source.json" "$tool" upgrade "$CANDIDATE" --yes --accept-not-rollback-safe </dev/null >"$work/$name.out" 2>&1 &
  engine=$!
  for _ in $(seq 1 6000); do
    if past "$step" || ! kill -0 "$engine" 2>/dev/null; then break; fi
    sleep 0.01
  done
  kill -KILL "$engine" 2>/dev/null || true
  wait "$engine" 2>/dev/null || true
  if ! journal_says in-progress; then tail -n 8 "$work/$name.out" >&2; fi
  must "$name: killed on the way" journal_says in-progress
  at=$(journal_step)
  echo "      at $at, $("$VARLATCH" --version) installed"
  restarted
  held_mid_upgrade "$name" "$at"
  upgrade "$name-again" "$VARLATCH"
  if [ "$status" != 0 ]; then tail -n 8 "$work/$name-again.out" >&2; fi
  check "$name: finished by the installed varlatch: it exits 0" [ "$status" = 0 ]
  if journal_says undone; then
    check "$name: undone: $FROM serves" serves "$FROM"
  else
    if [ "$FROM_JOURNAL" = 1 ]; then
      if [ "$at" != checked ]; then fail "$name: finished before checked (at $at)"; fi
    else
      # The candidate stood in the database's place, and serves it.
      case "$at" in verified | snapshot | stopping | stopped) fail "$name: finished, and the database was not swapped" ;; esac
    fi
    check "$name: finished: $CANDIDATE serves" serves "$CANDIDATE"
    check "$name: the journal says done" journal_says "done"
  fi
  check "$name: the data is there" has FIRST
  check "$name: the data directory is varlatch's" data_is_varlatchs
  check "$name: the keys are root's" keys_are_roots
  check "$name: varlatch doctor passes" doctor
  if [ "$failures" -gt 0 ]; then finish; fi
  if ! journal_says undone; then
    rm -f "$tool"
    uninstall
    must "$name: uninstalled" host_is_empty
    install_from
    install -m 755 "$built/from/varlatch" "$tool"
  fi
done
must "from-kill: $FROM serves, to go on from" serves "$FROM"
# And the candidate's varlatch, finished by the one it installed.
install -m 755 "$client_bin" "$tool"
if [ "$FROM_JOURNAL" = 0 ]; then
  # Its first act, before there is a journal of its own: it installs itself. The
  # installed varlatch goes on from there.
  export VARLATCH_TEST_UPGRADE_KILL="install:$CANDIDATE:varlatch"
  upgrade from-new-first "$tool" "$CANDIDATE" --yes --accept-not-rollback-safe
  unset VARLATCH_TEST_UPGRADE_KILL
  check "from-new-first: killed there" [ "$status" = 137 ]
  check "from-new-first: nothing is in progress" not_in_progress
  check "from-new-first: $CANDIDATE's varlatch beside $FROM's varlatchd" [ "$("$VARLATCH" --version), $("$VARLATCHD" --version)" = "varlatch $CANDIDATE, varlatchd $FROM" ]
  restarted
  check "from-new-first: $FROM answers" ready
  check "from-new-first: the data is there" has FIRST
  if [ "$failures" -gt 0 ]; then finish; fi
  killed_from stopped "$VARLATCH"
else
  # $FROM reads format 2 journals, so the candidate installs its varlatch only
  # after keeping the original database, with the journal at kept.
  export VARLATCH_TEST_UPGRADE_KILL="install:$CANDIDATE:varlatch"
  upgrade from-new-first "$tool" "$CANDIDATE" --yes --accept-not-rollback-safe
  unset VARLATCH_TEST_UPGRADE_KILL
  check "from-new-first: killed there" [ "$status" = 137 ]
  check "from-new-first: the journal says in progress" journal_says in-progress
  check "from-new-first: the journal is at kept" [ "$(journal_step)" = kept ]
  check "from-new-first: $CANDIDATE's varlatch beside $FROM's varlatchd" [ "$("$VARLATCH" --version), $("$VARLATCHD" --version)" = "varlatch $CANDIDATE, varlatchd $FROM" ]
  restarted
  held_mid_upgrade from-new-first kept
  upgrade from-new-first-again "$VARLATCH"
  if [ "$status" != 0 ]; then tail -n 8 "$work/from-new-first-again.out" >&2; fi
  check "from-new-first: finished by the installed varlatch: it exits 0" [ "$status" = 0 ]
  check "from-new-first: undone: $FROM serves" serves "$FROM"
  check "from-new-first: the journal says undone" journal_says undone
  check "from-new-first: the data is there" has FIRST
  check "from-new-first: the data directory is varlatch's" data_is_varlatchs
  check "from-new-first: the keys are root's" keys_are_roots
  check "from-new-first: varlatch doctor passes" doctor
  if [ "$failures" -gt 0 ]; then finish; fi
fi
for point in $FROM_KILLS; do killed_from "$point"; done
install -m 755 "$built/from/varlatch" "$tool"
touch "$work/now"
upgrade to-candidate "$tool" "$CANDIDATE" --yes --accept-not-rollback-safe
upgraded to-candidate "$CANDIDATE"
must "to-candidate: the data is there" has FIRST
put SECOND
if [ "$FROM_JOURNAL" = 1 ]; then
  check "to-candidate: the snapshot is root's, in a directory of its own" [ "$(find /usr/local/lib/varlatch/snapshots -name snapshot.vltbak -newer "$work/now" -exec stat -c '%a %U' {} +)" = '600 root' ]
  check "to-candidate: the snapshot directories are root's alone" [ "$(find /usr/local/lib/varlatch/snapshots -type d -exec stat -c '%a %U' {} + | sort -u)" = '700 root' ]
  check "to-candidate: no snapshot in the data directory" [ -z "$(find /var/lib/varlatch/upgrades -name 'snapshot*' -newer "$work/now" -print -quit)" ]
else
  check "to-candidate: the snapshot is kept" test -n "$(find /var/lib/varlatch/upgrades -name 'snapshot*' -print -quit)"
fi

install -m 755 "$client_bin" "$tool"
if has_rollback; then
  if [ "$FROM_ROLLBACK" = 0 ]; then
    before=$(sha256sum /etc/varlatch/upgrade.json "$VARLATCH" "$VARLATCHD")
    upgrade by-hand "$tool" --rollback --yes --accept-data-loss
    check "by-hand: a rollback to $FROM is refused" [ "$status" != 0 ]
    check "by-hand: it gives the steps" says by-hand "losing every change made since the pre-upgrade snapshot"
    check "by-hand: nothing changed" [ "$before" = "$(sha256sum /etc/varlatch/upgrade.json "$VARLATCH" "$VARLATCHD")" ]
    check "by-hand: $CANDIDATE still serves" serves "$CANDIDATE"
    # The steps as printed, one command each, and the way back from the last.
    sed -n 's/^  sudo //p' "$work/by-hand.out" >"$work/by-hand.sh"
    sed -n '/^To go back on it/,$s/^  [0-9][0-9, ]*: sudo //p' "$work/by-hand.out" >"$work/way-back.sh"
    check "by-hand: eight steps, the check first and the start last" [ "$(sed -n '1s/ --in .*//p;$p' "$work/by-hand.sh" | tr '\n' ' ')$(wc -l <"$work/by-hand.sh")" = "$VARLATCHD admin backup restore --check --opens systemctl enable --now varlatchd 8" ]
    check "by-hand: five commands back" [ "$(wc -l <"$work/way-back.sh")" = 5 ]
    by_hand() { # <what>
      if ! sh -e "$work/by-hand.sh" >"$work/by-hand-steps.out" 2>&1; then
        fail "$1: a step: $(tail -n 4 "$work/by-hand-steps.out")"
        finish
      fi
      check "$1: $FROM serves again" serves "$FROM"
      check "$1: the data from before the upgrade is there" has FIRST
      check "$1: what changed since is lost, as it says" has_not SECOND
      check "$1: the data directory is varlatch's" data_is_varlatchs
      check "$1: the keys are root's" keys_are_roots
      check "$1: varlatch doctor passes" doctor
    }
    by_hand by-hand
    if sh -e "$work/way-back.sh" >"$work/way-back.out" 2>&1; then
      check "way-back: $CANDIDATE serves again" serves "$CANDIDATE"
      check "way-back: what changed since the upgrade is there" has SECOND
      check "way-back: the journal is the upgrade's" journal_says "done"
      check "way-back: the data directory is varlatch's" data_is_varlatchs
      check "way-back: varlatch doctor passes" doctor
    else
      fail "way-back: a command: $(tail -n 4 "$work/way-back.out")"
    fi
    if [ "$failures" -gt 0 ]; then finish; fi
    # It is kept, and is in the way of the same steps again.
    rm -r /usr/local/lib/varlatch/by-hand-*
    by_hand by-hand-again
    if [ "$failures" -gt 0 ]; then finish; fi
  else
    if grep -q '^  "rollbackSafe": *true' /etc/varlatch/upgrade.json; then
      # Interrupted once $FROM's binaries are back: $FROM's own varlatch reads
      # the rollback's journal and undoes it.
      export VARLATCH_TEST_UPGRADE_KILL="installed"
      upgrade back-from-kill "$VARLATCH" --rollback --yes
      unset VARLATCH_TEST_UPGRADE_KILL
      check "back-from-kill: killed there" [ "$status" = 137 ]
      check "back-from-kill: the journal says in progress" journal_says in-progress
      check "back-from-kill: $FROM's binaries are in place" [ "$("$VARLATCH" --version), $("$VARLATCHD" --version)" = "varlatch $FROM, varlatchd $FROM" ]
      restarted
      held_mid_upgrade back-from-kill installed
      upgrade back-from-kill-again "$VARLATCH"
      if [ "$status" != 0 ]; then tail -n 8 "$work/back-from-kill-again.out" >&2; fi
      check "back-from-kill: undone by $FROM's varlatch: it exits 0" [ "$status" = 0 ]
      check "back-from-kill: undone: $CANDIDATE serves" serves "$CANDIDATE"
      check "back-from-kill: the journal is the upgrade's again" sh -c '! grep -q "^  \"kind\": *\"rollback\"" "$1" && grep -q "\"lastRollback\"" "$1"' sh /etc/varlatch/upgrade.json
      check "back-from-kill: the journal says done" journal_says "done"
      check "back-from-kill: the data is there" has SECOND
      check "back-from-kill: the data directory is varlatch's" data_is_varlatchs
      check "back-from-kill: the keys are root's" keys_are_roots
      check "back-from-kill: varlatch doctor passes" doctor
      if [ "$failures" -gt 0 ]; then finish; fi

      # Binaries only: the declaration allows keeping the database.
      upgrade back-from "$VARLATCH" --rollback --yes
      upgraded back-from "$FROM"
      check "back-from: the journal is the rollback's" grep -q '^  "kind": *"rollback"' /etc/varlatch/upgrade.json
      check "back-from: the binaries alone: a change made since is kept" has SECOND
      if [ "$FROM_HELD" = 1 ]; then check "back-from: not held" not_held; fi
      check "back-from: varlatch doctor passes" doctor
      if [ "$failures" -gt 0 ]; then finish; fi

      # Snapshot way back to $FROM: $NEXT declares itself rollback-safe for
      # $CANDIDATE, not for $FROM.
      upgrade from-to-next-refused "$tool" "$NEXT" --yes
      check "from-to-next: refused unless accepted" [ "$status" != 0 ]
      upgrade from-to-next "$tool" "$NEXT" --yes --accept-not-rollback-safe
      upgraded from-to-next "$NEXT"
      put FROM_LOSS
      check "from-loss: change made after the upgrade is read back" has FROM_LOSS
      upgrade from-loss-refused "$VARLATCH" --rollback --yes
      check "from-loss: refused without --accept-data-loss" [ "$status" != 0 ]
      check "from-loss: $NEXT still serves" serves "$NEXT"
      check "from-loss: the change is still there" has FROM_LOSS
      upgrade from-loss "$VARLATCH" --rollback --accept-data-loss
      upgraded from-loss "$FROM"
      check "from-loss: the journal is the rollback's" grep -q '^  "kind": *"rollback"' /etc/varlatch/upgrade.json
      check "from-loss: what was there before the upgrade is there" has FIRST
      check "from-loss: the earlier change is there too" has SECOND
      check "from-loss: what changed since is lost, as it says" has_not FROM_LOSS
      if [ "$FROM_HELD" = 1 ]; then
        check "from-loss: held until it is resumed" held
        check "from-loss: resumed" "$VARLATCH" admin restore resume --config "$CONF"
        check "from-loss: it is held no more" not_held
      fi
      check "from-loss: varlatch doctor passes" doctor
      if [ "$failures" -gt 0 ]; then finish; fi
    else
      # Snapshot way only: the candidate does not declare itself rollback-safe
      # for $FROM.
      upgrade from-loss-refused "$VARLATCH" --rollback --yes
      check "from-loss: refused without --accept-data-loss" [ "$status" != 0 ]
      check "from-loss: $CANDIDATE still serves" serves "$CANDIDATE"
      check "from-loss: the change is still there" has SECOND
      upgrade from-loss "$VARLATCH" --rollback --accept-data-loss
      upgraded from-loss "$FROM"
      check "from-loss: the journal is the rollback's" grep -q '^  "kind": *"rollback"' /etc/varlatch/upgrade.json
      check "from-loss: what was there before the upgrade is there" has FIRST
      check "from-loss: what changed since is lost, as it says" has_not SECOND
      if [ "$FROM_HELD" = 1 ]; then
        check "from-loss: held until it is resumed" held
        check "from-loss: resumed" "$VARLATCH" admin restore resume --config "$CONF"
        check "from-loss: it is held no more" not_held
      fi
      check "from-loss: varlatch doctor passes" doctor
      if [ "$failures" -gt 0 ]; then finish; fi
    fi
  fi
  touch "$work/now"
  killed_from checked
  # The new engine's snapshot is root's, out of varlatchd's reach.
  check "snapshot: root's, in a directory of its own" [ "$(find /usr/local/lib/varlatch/snapshots -name snapshot.vltbak -newer "$work/now" -exec stat -c '%a %U' {} +)" = '600 root' ]
  check "snapshot: the directories are root's alone" [ "$(find /usr/local/lib/varlatch/snapshots -type d -exec stat -c '%a %U' {} + | sort -u)" = '700 root' ]
  check "snapshot: none in the data directory" [ -z "$(find /var/lib/varlatch/upgrades -name 'snapshot*' -newer "$work/now" -print -quit)" ]
  put SECOND
else
  echo "SKIP  by-hand: this candidate has no upgrade --rollback"
fi
must "the candidate has the data" has SECOND

# Its keys are encrypted from here on.
save_keys
if ! "$VARLATCHD" admin kek protect --host-key --config "$CONF" >"$work/protect.out" 2>&1; then tail -n 8 "$work/protect.out" >&2; fi
cred=.cred
must "protected: the keys are encrypted, and root's" keys_are_roots
must "protected: $CANDIDATE serves" serves "$CANDIDATE"
check "protected: varlatch doctor passes" doctor
if has_rollback && [ "$FROM_KEYS" = 1 ]; then
  if grep -q '^  "rollbackSafe": *true' /etc/varlatch/upgrade.json; then
    upgrade protected-back "$VARLATCH" --rollback --yes
    upgraded protected-back "$FROM"
    check "protected-back: the data is there" has SECOND
    check "protected-back: varlatch doctor passes" doctor
    upgrade protected-again "$tool" "$CANDIDATE" --yes
    upgraded protected-again "$CANDIDATE"
    check "protected-again: the data is there" has SECOND
    check "protected-again: varlatch doctor passes" doctor
  fi
elif has_rollback && [ "$FROM_ROLLBACK" = 1 ]; then
  before=$(sha256sum /etc/varlatch/upgrade.json "$VARLATCH" "$VARLATCHD")
  upgrade protected-back "$VARLATCH" --rollback --yes --accept-data-loss
  check "protected: a rollback to $FROM, which cannot open the keys, is refused" [ "$status" != 0 ]
  check "protected: it says what to do" says protected-back "go back to plain key files first"
  check "protected: nothing changed" [ "$before" = "$(sha256sum /etc/varlatch/upgrade.json "$VARLATCH" "$VARLATCHD")" ]
  check "protected: $CANDIDATE still serves" serves "$CANDIDATE"
fi
if [ "$failures" -gt 0 ]; then finish; fi

# --- 3. to a release that never serves ---

upgrade broken "$VARLATCH" "$BROKEN" --yes
check "broken: exits with a failure" [ "$status" != 0 ]
check "broken: it says that it was undone" says broken "it was undone: $CANDIDATE serves"
check "broken: $CANDIDATE serves" serves "$CANDIDATE"
check "broken: the journal says undone" journal_says undone
check "broken: the data is there" has SECOND
check "broken: the data directory is varlatch's" data_is_varlatchs
if [ "$failures" -gt 0 ]; then finish; fi

# --- 4. killed at each step ---

for point in $KILLS; do
  name=$(echo "kill-$point" | tr ':' '-')
  export VARLATCH_TEST_UPGRADE_KILL="$point"
  upgrade "$name" "$VARLATCH" "$NEXT" --yes
  unset VARLATCH_TEST_UPGRADE_KILL
  # A kill in the child that works in the data directory ends its parent.
  case "$point" in
    data:*) check "$name: killed there" [ "$status" = 1 ] ;;
    *) check "$name: killed there" [ "$status" = 137 ] ;;
  esac
  check "$name: the journal says in progress" journal_says in-progress
  restarted
  step=$(journal_step)
  case "$GATE $step" in
    '1 stopping' | '1 stopped' | '1 prepared' | '1 kept' | '1 installed' | '1 swapped' | '1 started' | '1 checked')
      check "$name: varlatchd serves nothing until the upgrade is over" not_answering
      ;;
  esac
  # A client's write, if it is taken. The release that takes it may not be
  # ready at once: it is tried for a few seconds.
  item=MEANWHILE_$(echo "$point" | tr -c 'A-Za-z0-9\n' _ | tr '[:lower:]' '[:upper:]')
  written=no
  for _ in 1 2; do
    if put "$item"; then written=yes; break; fi
    sleep 1
  done
  upgrade "$name-again" "$VARLATCH"
  if [ "$status" != 0 ]; then tail -n 8 "$work/$name-again.out" >&2; fi
  check "$name: run again, it exits 0" [ "$status" = 0 ]
  if [ "$point" = checked ]; then
    check "$name: finished: $NEXT serves" serves "$NEXT"
    check "$name: the journal says done" journal_says "done"
  else
    check "$name: undone: $CANDIDATE serves" serves "$CANDIDATE"
    check "$name: the journal says undone" journal_says undone
  fi
  check "$name: the data is there" has SECOND
  check "$name: the data directory is varlatch's" data_is_varlatchs
  check "$name: varlatch doctor passes" doctor
  if [ "$written" = no ]; then
    pass "$name: no write was taken in between"
  else
    # Undone, the previous database is as it was: a write the next release's
    # copy took is in it only when that copy's write-ahead log was read into
    # it. Before the copy is in its place, and once finished, it must be there.
    case "$point" in
      swap:database-in | install:* | installed | data:swap:* | swapped | start:* | started)
        if has "$item"; then wrong='is in the previous database, from the other one'; else wrong='is lost'; fi
        ;;
      *) if has "$item"; then wrong=''; else wrong='is lost'; fi ;;
    esac
    if [ -z "$wrong" ]; then
      pass "$name: a write taken in between is there"
    elif [ "$GATE" = 1 ]; then
      fail "$name: a write taken in between $wrong"
    else
      echo "KNOWN $name: a write taken in between $wrong (varlatchd serves while the upgrade is not over)"
    fi
  fi
  if [ "$failures" -gt 0 ]; then finish; fi
done

# --- 5. the rollback ---

# killed_rollback <name> <point> <arguments...>: a rollback killed there, then
# a restart; what it left, and what it goes to, in $left and $to. Run again,
# it is undone, or finished once it is checked.
killed_rollback() {
  name=$1 point=$2
  shift 2
  export VARLATCH_TEST_UPGRADE_KILL="$point"
  upgrade "$name" "$VARLATCH" --rollback "$@"
  unset VARLATCH_TEST_UPGRADE_KILL
  case "$point" in
    data:*) check "$name: killed there" [ "$status" = 1 ] ;;
    *) check "$name: killed there" [ "$status" = 137 ] ;;
  esac
  check "$name: the journal says in progress" journal_says in-progress
  restarted
  step=$(journal_step)
  check "$name: varlatchd serves nothing until the rollback is over" not_answering
  upgrade "$name-again" "$VARLATCH"
  if [ "$status" != 0 ]; then tail -n 8 "$work/$name-again.out" >&2; fi
  check "$name: run again, it exits 0" [ "$status" = 0 ]
  if [ "$step" = checked ]; then
    check "$name: finished: $to serves" serves "$to"
    check "$name: the journal is the rollback's" grep -q '^  "kind": *"rollback"' /etc/varlatch/upgrade.json
  else
    check "$name: undone: $left serves" serves "$left"
    if has_hold; then check "$name: undone: not held" not_held; fi
    check "$name: the journal is the upgrade's again" sh -c '! grep -q "^  \"kind\": *\"rollback\"" "$1" && grep -q "\"lastRollback\"" "$1"' sh /etc/varlatch/upgrade.json
  fi
  check "$name: the journal says done" journal_says "done"
  check "$name: the data is there" has THIRD
  check "$name: the data directory is varlatch's" data_is_varlatchs
  check "$name: the keys are root's" keys_are_roots
  check "$name: varlatch doctor passes" doctor
  if [ "$failures" -gt 0 ]; then finish; fi
}

if has_rollback; then
  put THIRD
  left=$NEXT to=$CANDIDATE
  for at_point in stopping stop:done stopped prepared "install:$CANDIDATE:varlatchd" "install:$CANDIDATE:varlatch" installed swapped "start:$CANDIDATE" started checked; do
    killed_rollback "$(echo "rollback-$at_point" | tr ':' '-')" "$at_point" --yes
  done
  check "rollback: the binaries alone: a change made since is kept" has THIRD
  # Killed once it is over: there is nothing to finish.
  export VARLATCH_TEST_UPGRADE_KILL="done"
  upgrade to-next-again "$VARLATCH" "$NEXT" --yes
  unset VARLATCH_TEST_UPGRADE_KILL
  check "kill-done: killed there" [ "$status" = 137 ]
  restarted
  check "kill-done: $NEXT serves" serves "$NEXT"
  check "kill-done: the journal says done" journal_says "done"
  check "kill-done: the data is there" has THIRD
  upgrade rollback "$VARLATCH" --rollback --yes
  upgraded rollback "$CANDIDATE"
  check "rollback: not killed: a change made since is kept" has THIRD
  upgrade unsafe-refused "$VARLATCH" "$UNSAFE" --yes
  check "unsafe: refused unless accepted" [ "$status" != 0 ]
  upgrade unsafe "$VARLATCH" "$UNSAFE" --yes --accept-not-rollback-safe
  upgraded unsafe "$UNSAFE"
  put FOURTH
  upgrade loss-refused "$VARLATCH" --rollback --yes
  check "snapshot: refused without --accept-data-loss" [ "$status" != 0 ]
  check "snapshot: $UNSAFE still serves" serves "$UNSAFE"
  check "snapshot: the change is still there" has FOURTH
  left=$UNSAFE
  for at_point in stopping stop:done stopped prepared data:keep-original:link:varlatch.db kept "install:$CANDIDATE:varlatchd" "install:$CANDIDATE:varlatch" installed rollback:restored swapped "start:$CANDIDATE" started checked; do
    # Off a terminal --accept-data-loss is enough.
    killed_rollback "$(echo "loss-$at_point" | tr ':' '-')" "$at_point" --accept-data-loss
    if [ "$at_point" != checked ]; then check "loss-$at_point: the change is still there" has FOURTH; fi
  done
  check "snapshot: what was there before the upgrade is there" has THIRD
  check "snapshot: what changed since is lost, as it says" has_not FOURTH
  if has_hold; then
    # It is a restore too.
    check "snapshot: held until it is resumed" held
    check "snapshot: resumed" "$VARLATCH" admin restore resume --config "$CONF"
  fi
  upgrade after-loss "$VARLATCH" "$NEXT" --yes
  upgraded after-loss "$NEXT"
else
  echo "SKIP  rollback: this candidate has no upgrade --rollback"
fi

# --- 5b. killed in an undo ---

# After the rollbacks: an upgrade that was undone leaves none to roll back.

for point in $UNDOS; do
  name=$(echo "undo-$point" | tr ':' '-')
  export VARLATCH_TEST_UPGRADE_KILL="$point"
  upgrade "$name" "$VARLATCH" "$BROKEN" --yes --accept-not-rollback-safe
  unset VARLATCH_TEST_UPGRADE_KILL
  case "$point" in
    data:*) check "$name: killed there" [ "$status" = 1 ] ;;
    *) check "$name: killed there" [ "$status" = 137 ] ;;
  esac
  restarted
  item=UNDO_$(echo "$point" | tr -c 'A-Za-z0-9\n' _ | tr '[:lower:]' '[:upper:]')
  written=no
  for _ in 1 2; do
    if put "$item"; then written=yes; break; fi
    sleep 1
  done
  over=no
  if journal_says undone; then over=yes; fi
  if [ "$over" = no ]; then
    check "$name: varlatchd serves nothing until the upgrade is over" [ "$written" = no ]
    upgrade "$name-again" "$VARLATCH"
    if [ "$status" != 0 ]; then tail -n 8 "$work/$name-again.out" >&2; fi
    check "$name: run again, it exits 0" [ "$status" = 0 ]
  fi
  check "$name: undone: $NEXT serves" serves "$NEXT"
  check "$name: the journal says undone" journal_says undone
  check "$name: the data is there" has SECOND
  check "$name: the data directory is varlatch's" data_is_varlatchs
  if [ "$written" = yes ]; then check "$name: a write taken in between is there" has "$item"; fi
  if [ "$failures" -gt 0 ]; then finish; fi
done

journalctl -u varlatchd.service --no-pager >"$work/journal.txt" 2>&1 || true
check "no key in an upgrade's output, its journal or the unit's" no_key_in "$work"/*.out "$work/journal.txt" /etc/varlatch/upgrade.json
check "varlatch doctor passes" doctor

# --- 6. uninstalled ---

rm -f "$tool"
uninstall
cred=''
if host_is_empty; then pass "uninstalled: nothing is left"; else fail "uninstalled: left:$there"; fi
if [ "$failures" -gt 0 ]; then finish; fi

# --- 7. the candidate on an empty host ---

install -m 755 "$client_bin" "$VARLATCH"
install -m 755 "$built/releases/$CANDIDATE"/varlatchd-* "$VARLATCHD"
install -m 644 "$unit" /etc/systemd/system/varlatchd.service
systemctl daemon-reload
set +e
"$built/bin/setupterminal" -enrollpasskey "$built/bin/enrollpasskey" -connect "$URL" -link-file "$work/terminal-link" \
  -public-url https://vault.varlatch.test "$VARLATCH" >"$work/terminal.out" 2>&1
status=$?
set -e
check "terminal: setup ends well, the link and both keys as it showed them" [ "$status" = 0 ]
must "terminal: $CANDIDATE serves" serves "$CANDIDATE"
check "terminal: a backup" sh -c '"$1" admin backup run --json >"$2"' sh "$VARLATCH" "$work/backup.json"
archive=$(sed -n 's/.*"path": *"\([^"]*\.vltbak\)".*/\1/p' "$work/backup.json" | head -n 1)
cp "$archive" "$work/saved/archive.vltbak"
save_keys
admin=$("$VARLATCHD" admin bootstrap-status --config "$CONF" | grep -o '"id":"[^"]*"')
teardown
set +e
"$VARLATCH" setup --ingress proxy --public-url https://vault.varlatch.test --backups host --accept-slow-disk --attest --admin-wait 0s \
  --admin-link-out "$work/restore-link" --restore "$work/saved/archive.vltbak" \
  --root-kek-file "$work/saved/root-kek" --backup-key-file "$work/saved/backup-key" --key-protection host </dev/null >"$work/restore.out" 2>&1
status=$?
set -e
if [ "$status" != 0 ]; then tail -n 8 "$work/restore.out" >&2; fi
must "restore: setup --restore onto the emptied host exits 0" [ "$status" = 0 ]
cred=.cred
check "restore: the keys are encrypted, and root's" keys_are_roots
check "restore: $CANDIDATE serves" serves "$CANDIDATE"
check "restore: the administrator is back" sh -c '"$1" admin bootstrap-status --config "$2" | grep -qF "$3,\"enabled\":true,\"hasPasskey\":true"' sh "$VARLATCHD" "$CONF" "$admin"
check "restore: varlatch doctor passes" doctor
if has_hold; then
  # What the archive holds may be undone since: the work waits for the
  # operator, and so does an upgrade.
  check "hold: a restored installation is held" held
  install -m 755 "$client_bin" "$tool"
  upgrade held "$tool" "$NEXT" --yes
  check "hold: an upgrade is refused" [ "$status" != 0 ]
  check "hold: it says what to run" says held "restore resume"
  check "hold: $CANDIDATE still serves, held" held
  check "hold: resumed" "$VARLATCH" admin restore resume --config "$CONF"
  check "hold: it is held no more" not_held
  upgrade resumed "$tool" "$NEXT" --yes
  upgraded resumed "$NEXT"
  check "hold: not held after the upgrade" not_held
  rm -f "$tool"
else
  echo "SKIP  hold: this candidate holds no restored installation"
fi
check "restore: no key in an output" no_key_in "$work/terminal.out" "$work/restore.out" "$work/backup.json"
uninstall
if host_is_empty; then pass "uninstalled again: nothing is left"; else fail "uninstalled again: left:$there"; fi
finish
