#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs the real-source rehearsal (step 7.8b) on this host:
#
#   run.sh <typescript-checkout> <run> [<release-dir>]
#
# Builds varlatch (-tags rehearsal,crashpoint; the crash points do nothing
# unless VL_RH_KILL asks), varlatchd and this package's test
# binary in golang:1.27.4 (Go caches under ~/.cache), the TypeScript images
# with images.sh unless <release-dir> holds them already, then runs the
# test binary as root in a runner container (runner.Dockerfile), with the
# host's Docker. Its files, and its report, go under
# $VL_RH_ROOT/<run> (default: ./rehearsal-runs). One run at a time; every
# container, network and volume is named vl-rh-<run>-... and removed by
# that name when the run ends (VL_RH_KEEP=1 keeps the installations).
#
# VL_RH_SOURCE=restore:<archive> (B6) restores that archive, with
# VL_RH_RESTORE_BEK and VL_RH_RESTORE_KEK (its keys, files of mode 0600),
# instead of seeding; the three are files the operator copied to this host,
# mounted read-only into the runner. VL_RH_ONLY=bundle makes a synthetic
# production-shaped archive (VL_RH_AUDIT_ROWS: with so many audit events more)
# and its keys in VL_RH_BUNDLE_OUT (an empty
# directory), for B6 without production's. With VL_RH_KEEP=1 a restored
# installation is kept whole, the Root KEK's copy in its Compose
# directory's secrets/ included: remove it by hand (shred -u) when done.
#
# VL_RH_KILL=barrier|transfer (own proxy or public ingress) adds the kill
# case: two fresh sources, a migration of each killed there, then --abort on
# the first and --resume on the second (VL_RH_ONLY=kill runs it alone).
# VL_RH_ONLY=setup only sets the source up. Each of the two variables is
# honoured or refused before anything starts, never left aside: the cases of
# VL_RH_INGRESS=coolify, tailnet and combined take neither.
#
# VL_RH_MEMORY=1 (a restored copy, B6; off by default): what the copy holds
# stays in memory. The run's directories, the target's, the archive, the keys,
# TMPDIR and HOME must be on a tmpfs already (checked, never mounted here).
# Docker's part goes through a docker of the run's own, first on its PATH:
# every volume is a directory of that tmpfs, no container has a log, and all
# but the dashboard have a read-only layer, with their /tmp and /run in
# memory. It is refused without enough memory (the archive's size and a
# margin; VL_RH_MEMORY_MARGIN_MIB, 2048), and on the box with swap that is
# neither encrypted nor in memory (zram). The end checks each container as it
# was before its removal, and that no value the CLI read is in the target's
# log, the unit's journal or the run's log. What it does not cover:
#   - Docker's own files of a container while there is one (its environment,
#     the run's own passwords; its labels and mounts), and the image layers:
#     no data of the copy's;
#   - the dashboard's own layer: what it wrote is seen at the end, a file it
#     wrote and removed is not (what it buffers is in memory);
#   - the run's report and log, on disk: redacted, and searched for the values
#     of the one Project the CLI read, those of 12 characters or more;
#   - the journal's other lines (systemd's, Docker's, sudo's);
#   - the host's memory itself: a kernel crash dump, hibernation, a provider's
#     snapshot of the machine;
#   - a run that is killed: what it left is on the tmpfs, until it is unmounted.
#
# VL_RH_PROFILE=box (the experiments server; internal
# docs/design/go-step8-rehearsals.md): run by the owner as root on the
# host (sudo -i first), the test binary directly on the host, with real
# systemd and the box's cases (VL_RH_INGRESS=public|coolify, ...). It never
# stops, removes or rebinds anything that is not this run's; the run's
# files are handed back to the user who ran sudo.
#
# VL_RH_INGRESS=public (B2): VL_RH_PUBLIC_NAME must resolve, on this host,
# to VL_RH_PUBLIC_BIND (migrate checks the public URL by its name; the box's
# wildcard does), refused otherwise; migrate trusts the CA the run's Pebble
# issues from beside the host's roots (SSL_CERT_FILE, written by the case).
#
# VL_RH_TARGET=image (B3, with VL_RH_INGRESS=coolify): VL_RH_GO_IMAGE is
# migrate's --to-image form, repository:<release>@sha256:<digest>, the
# release being that of the varlatchd this script builds (its --version:
# 0.50.0-dev from a checkout; go/image/build.sh --version <release> with the
# run's bin/ as its assets makes such an image). migrate runs that varlatchd
# as the image's user (uid 65532), so VL_RH_ROOT must be a path it can pass
# through: outside a home of mode 0750, /srv/vl-rh-runs for example, never
# /srv/vl-rh (the case's own, removed per run). Both are refused before the
# owner's first step.
#
# VL_RH_SYNC=fakes (a workstation): the sync case, Sync Targets to the
# conformance suites' platform stand-ins, migrated and then pushed from Go
# (VL_RH_ONLY=sync runs it alone). VL_RH_SYNC=real (the owner, on the box):
# the same case against a throwaway GitHub repository and a lab Coolify
# application, VL_RH_SYNC_GITHUB_REPO (owner/vl-rh-...) and
# VL_RH_SYNC_GITHUB_TOKEN_FILE (a fine-grained token for that repository
# only, Secrets read and write), VL_RH_SYNC_COOLIFY_URL,
# VL_RH_SYNC_COOLIFY_TOKEN_FILE and VL_RH_SYNC_COOLIFY_APP (the
# application's UUID, its name vl-rh-...); the token files of mode 0600.
# VL_RH_SYNC_ALLOW_REPO and VL_RH_SYNC_ALLOW_APP name a throwaway without
# the vl-rh- prefix. The run writes and then deletes its own VLRH_<hex>_*
# values only (the report names the prefix before the first write); after
# an abnormal end (a kill, a power cut), delete VLRH_* by hand from the
# throwaway repository and application. VL_RH_KEEP=1 keeps the source,
# whose database holds both tokens sealed, beside its Root KEK: remove it
# by hand when done.
#
# VL_RH_INGRESS=combined (B3 on production's topology, the box, with
# VL_RH_TARGET=image and the B3 inputs above): the lab Coolify and the
# tailscale sidecar together. The source app is deployed from the release's
# docker-compose.coolify-tailscale.yml in a copy of its infra/ the run serves
# over Git (VL_RH_GIT_NAME, a name that leads to the lab Coolify's proxy),
# with two settings and a mount added to the sidecar: the login server (the
# run's Headscale, published on docker0's address) and its CA.
# VL_RH_COOLIFY_TARGET is the Go app's UUID; its paths are the Compose file's
# defaults, in /srv/varlatch (Coolify ignores the variables), which must not
# be there: the run makes it, marks it as its own, and removes it. The run writes the route migrate
# prints to the proxy's dynamic configuration, and removes it.
#
# VL_RH_INGRESS=tailnet (a workstation or the box): the tailnet case, the
# name handoff on a Headscale the run starts; with VL_RH_TAILSCALE_OAUTH_FILE,
# VL_RH_TAILSCALE_AUTH_KEY_FILE and VL_RH_TAILSCALE_TAILNET (the owner, on
# the box), on the owner's Tailscale tailnet instead. There, only the client
# node logs out at the end: the sidecars' and targets' devices
# (vl-rh-<run>-tailnet, vl-rh-<run>-tailnet-abort and their -vl-<op>-o and -n
# renames) stay in the tailnet; delete vl-rh-<run>-* in its admin console.
#
# VL_RH_TAILNET_BROWSER=1 (the tailnet case, on the workstation a person is
# at): the first installation's public URL is on localhost, and the run waits
# three times for that person's browser: a passkey enrolled and a protected
# value read before the handoff; a sign-in with that passkey and the same read
# after it; and both again after the rollback. The run prints one command, and
# goes on by itself when the server has seen each (VL_RH_PAUSE_TIMEOUT at most,
# 30m is enough). On Tailscale the read is the dashboard's, over the tailnet
# browser endpoint at the name that moves, so the owner's VL_RH_TAILSCALE_* are
# accepted on a workstation too; the workstation itself joins nothing. On
# Headscale, which issues no certificates, there is no such endpoint: the run
# reads over the tailnet listener itself, which tests this step's own parts.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: run.sh <typescript-checkout> <run> [<release-dir>]" >&2; exit 64; }
profile=${VL_RH_PROFILE:-workstation}
if [ "$profile" = box ] && [ "$(id -u)" != 0 ]; then
  echo "the box profile runs as root: sudo -i, then run this again" >&2
  exit 64
fi
# The box's test timeout: the run's own work (6 h at most) plus every pause
# for the owner at its longest (VL_RH_PAUSE_TIMEOUT, default 2h, in h, m and
# s), so a slow owner never trips the timeout's panic, which skips the
# cleanups. The Coolify case pauses at most pause_budget times (the source
# and target apps, each exit 75 of the migration and the rollback, the
# cleanup), which the test holds it to; the other cases never pause.
duration_seconds() {
  [[ $1 =~ ^(([0-9]+)h)?(([0-9]+)m)?(([0-9]+)s)?$ ]] && [ -n "$1" ] || return 1
  echo $(( ${BASH_REMATCH[2]:-0} * 3600 + ${BASH_REMATCH[4]:-0} * 60 + ${BASH_REMATCH[6]:-0} ))
}
pause_budget=0
# The tailnet case's browser step (VL_RH_TAILNET_BROWSER=1): three waits for
# the person at the browser, each VL_RH_PAUSE_TIMEOUT at most.
[ "${VL_RH_TAILNET_BROWSER:-}" != 1 ] || pause_budget=3
[ "${VL_RH_INGRESS:-proxy}" != coolify ] || pause_budget=8
[ "${VL_RH_INGRESS:-proxy}" != combined ] || pause_budget=14
pause_seconds=$(duration_seconds "${VL_RH_PAUSE_TIMEOUT:-2h}") || {
  echo "VL_RH_PAUSE_TIMEOUT is hours, minutes and seconds (2h, 90m, 1h30m), not ${VL_RH_PAUSE_TIMEOUT}" >&2
  exit 64
}
# Refused here, before anything starts, as each pause would refuse it
# later (after the owner made the Coolify apps).
if [ "$pause_seconds" -le 0 ]; then
  echo "VL_RH_PAUSE_TIMEOUT must be longer than zero, not ${VL_RH_PAUSE_TIMEOUT}" >&2
  exit 64
fi
test_timeout=$(( 6 * 3600 + pause_budget * pause_seconds ))s
workstation_timeout=$(( 90 * 60 + pause_budget * pause_seconds ))s
if [ "$profile" = box ] && [ -z "${SUDO_UID:-}" ]; then
  echo "warning: SUDO_UID is not set (a root shell from su, not sudo -i): the run's files, its report" >&2
  echo "  included, stay root-owned under ${VL_RH_ROOT:-$PWD/rehearsal-runs}/$2; before fetch-report.sh can" >&2
  echo "  read them, chown -R <your user> that directory as root (or use sudo -i next time)" >&2
fi
here=$(cd "$(dirname "$0")" && pwd) gomod=$(cd "$here/../.." && pwd)
ts=$(cd "$1" && pwd) run=$2
[[ $run =~ ^[a-z0-9-]+$ ]] || { echo "run is lowercase letters, digits and dashes" >&2; exit 64; }
root=${VL_RH_ROOT:-$PWD/rehearsal-runs}/$run
target_root=${VL_RH_TARGET_ROOT:-/var/lib/vl-rh}
check_capacity() {
  local min_mem_mib=${VL_RH_MIN_MEM_MIB:-2048}
  local min_disk_mib=${VL_RH_MIN_DISK_MIB:-6144}
  local mem_avail_mib=""
  if [ -r /proc/meminfo ]; then
    mem_avail_mib=$(awk '/^MemAvailable:/ { printf "%d", $2 / 1024 }' /proc/meminfo)
  elif command -v free >/dev/null 2>&1; then
    mem_avail_mib=$(free -m | awk '/^Mem:/ { print $7 }')
  fi
  if [ -n "$mem_avail_mib" ] && [ "$mem_avail_mib" -lt "$min_mem_mib" ]; then
    echo "preflight: only ${mem_avail_mib} MiB memory available (need at least ${min_mem_mib} MiB; set VL_RH_MIN_MEM_MIB to override)" >&2
    exit 1
  fi
  local path check_path avail_mib
  for path in "$root" /var/lib/docker /var/lib; do
    check_path=$path
    while [ ! -e "$check_path" ] && [ "$check_path" != / ]; do
      check_path=$(dirname "$check_path")
    done
    [ -r "$check_path" ] || continue
    avail_mib=$(df -Pm "$check_path" | awk 'NR==2 { print $4 }')
    if [ -n "$avail_mib" ] && [ "$avail_mib" -lt "$min_disk_mib" ]; then
      echo "preflight: only ${avail_mib} MiB free on $path (need at least ${min_disk_mib} MiB; set VL_RH_MIN_DISK_MIB to override)" >&2
      exit 1
    fi
  done
}
check_capacity
mkdir -p "$root"/{bin,work,report}
release=${3:-$root/release}
runner=vl-rh-$run-runner
created_release=0
runner_built=0
cleanup_release() {
  docker rm -fv "vl-rh-$run-registry" >/dev/null 2>&1 || true
  if [ -f "$release/images.json" ]; then
    local ref tag_ref digest_ref
    while IFS= read -r ref; do
      [ -n "$ref" ] || continue
      tag_ref=${ref%%@*}
      digest_ref="${tag_ref%:*}@${ref#*@}"
      docker image rm "$tag_ref" >/dev/null 2>&1 || true
      docker image rm "$digest_ref" >/dev/null 2>&1 || true
    done < <(node -e 'const d = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); for (const r of Object.values(d.images || {})) console.log(r);' "$release/images.json" 2>/dev/null || true)
  fi
}
# B6's inputs: the archive and its keys (read-only), and the synthetic
# archive's directory, at their own paths in the runner.
mounts=()
bundle_out=
if [ "${VL_RH_ONLY:-}" = bundle ] && [ -n "${VL_RH_BUNDLE_OUT:-}" ]; then
  mkdir -p "$VL_RH_BUNDLE_OUT"
  bundle_out=$(cd "$VL_RH_BUNDLE_OUT" && pwd)
  mounts+=(-v "$bundle_out:$bundle_out")
fi
for f in "${VL_RH_TAILSCALE_OAUTH_FILE:-}" "${VL_RH_TAILSCALE_AUTH_KEY_FILE:-}"; do
  if [ "$profile" != box ] && [ -n "$f" ] && [ -f "$f" ]; then mounts+=(-v "$f:$f:ro"); fi
done
if [[ ${VL_RH_SOURCE:-} == restore:* ]]; then
  for f in "${VL_RH_SOURCE#restore:}" "${VL_RH_RESTORE_BEK:-}" "${VL_RH_RESTORE_KEK:-}"; do
    if [ -n "$f" ] && [ -f "$f" ]; then mounts+=(-v "$f:$f:ro"); fi
  done
fi
cleanup() {
  if [ "$runner_built" = 1 ]; then
    docker run --rm --name "vl-rh-$run-chown" -u 0 -v "$root:$root" "$runner" chown -R "$(id -u):$(id -g)" "$root" || true
    if [ -n "$bundle_out" ]; then
      docker run --rm --name "vl-rh-$run-chown" -u 0 -v "$bundle_out:$bundle_out" "$runner" chown -R "$(id -u):$(id -g)" "$bundle_out" || true
    fi
    docker image rm "$runner" >/dev/null 2>&1 || true
  fi
  # The stand-ins' key and the tailnet case's keys go whatever VL_RH_KEEP
  # says.
  rm -f "$root/work/sync-fakes/key.pem" "$root/work/tailnet-net/hs/tls.key" "$root/work/tailnet-net/node-auth-key" \
    "$root/work/tailnet-net/client.env" "$root"/work/tailnet-net/api-key-* 2>/dev/null || true
  # The tailnet installations' .env carry the nodes' auth key (on Tailscale
  # the owner's reusable one): the line goes, VL_RH_KEEP or not.
  # The browser step's link and profile.
  rm -rf "$root/work/browser" 2>/dev/null || true
  for f in "$root"/work/tailnet/compose/.env "$root"/work/tailnet-abort/compose/.env; do
    [ -f "$f" ] && sed -i '/^TS_AUTHKEY=/d' "$f" 2>/dev/null || true
  done
  if [ "${VL_RH_KEEP:-}" != 1 ]; then
    # The sync case's (VL_RH_SYNC=fakes), when an interrupt left them (the
    # test binary has no signal handler): its Compose stack, the
    # stand-ins' container and network, and their directory, by their
    # exact names. After a clean run there is nothing left to remove.
    docker compose -p "vl-rh-$run-sync" --profile deploy down -v --remove-orphans --timeout 20 >/dev/null 2>&1 || true
    docker rm -fv "vl-rh-$run-sync-fakes" >/dev/null 2>&1 || true
    docker network rm "vl-rh-$run-sync" >/dev/null 2>&1 || true
    rm -rf "$root/work/sync-fakes" 2>/dev/null || true
    # The tailnet case's (VL_RH_INGRESS=tailnet), the same way: its two
    # Compose stacks, Headscale and its network holder, the client node
    # (logged out first on the owner's tailnet), the network, the directory.
    for p in tailnet tailnet-abort; do
      docker compose -p "vl-rh-$run-$p" --profile deploy down -v --remove-orphans --timeout 20 >/dev/null 2>&1 || true
    done
    [ -z "${VL_RH_TAILSCALE_OAUTH_FILE:-}" ] || docker exec "vl-rh-$run-tailnet-client" tailscale logout >/dev/null 2>&1 || true
    docker rm -fv "vl-rh-$run-tailnet-client" "vl-rh-$run-headscale" "vl-rh-$run-headscale-net" \
      "vl-rh-$run-git" "vl-rh-$run-address" >/dev/null 2>&1 || true
    # The combined case's route in the lab Coolify's proxy, only this run's.
    if [ "$profile" = box ] && [ -n "${VL_RH_PUBLIC_NAME:-}" ] && [ "${VL_RH_INGRESS:-}" = combined ] &&
      grep -qsF "Host(\`$VL_RH_PUBLIC_NAME\`)" /data/coolify/proxy/dynamic/varlatch-rollback.yaml; then
      rm -f /data/coolify/proxy/dynamic/varlatch-rollback.yaml
    fi
    # Its Go app's directory, only when this run made it.
    if [ "$profile" = box ] && [ -e "/srv/varlatch/.vl-rh-$run" ]; then
      rm -rf /srv/varlatch
    fi
    docker network rm "vl-rh-$run-tailnet" >/dev/null 2>&1 || true
    rm -rf "$root/work/tailnet-net" 2>/dev/null || true
    if [ "$created_release" = 1 ]; then
      cleanup_release
    fi
    if [ -d "$target_root/$run" ]; then
      rm -rf "${target_root:?}/$run" 2>/dev/null || true
    fi
    if [ "$profile" = box ] && [ -d "/srv/vl-rh/$run" ]; then
      rm -rf "/srv/vl-rh/$run" 2>/dev/null || true
    fi
  fi
  if [ "$profile" = box ] && [ -n "${SUDO_UID:-}" ]; then
    chown -R "$SUDO_UID:$SUDO_GID" "$root" || true
  elif [ "$profile" = box ]; then
    echo "warning: SUDO_UID is not set: $root stays root-owned; chown -R <your user> it as root before fetch-report.sh" >&2
  fi
}
trap cleanup EXIT
if [ ! -f "$release/images.json" ]; then
  created_release=1
  "$here/images.sh" "$ts" "$run" "$release"
fi
# The Go caches: the workstation's (the module cache read-only, as the
# repository's other builds use it; VL_RH_GOMODCACHE names another, which must
# hold the checkout's modules), or on the box (or when absent), the run's own
# writable cache.
gomodshared=${VL_RH_GOMODCACHE:-$HOME/.cache/varlatch-gomod}
if [ "$profile" = box ] || [ ! -d "$gomodshared" ]; then
  mkdir -p "$root/cache/go" "$root/cache/mod"
  gocache=$root/cache/go gomodcache=$root/cache/mod:/gomod
else
  mkdir -p "$HOME/.cache/varlatch-go-nr"
  gocache=$HOME/.cache/varlatch-go-nr gomodcache=$gomodshared:/gomod:ro
fi
# -buildvcs=false: the checkout may be a Git one owned by the user who
# ran sudo, which Git refuses to read as root ("dubious ownership"), and a
# rehearsal build needs no VCS stamp.
# The browser step's person signs in on the dashboard, which the other cases
# never open: built in, as go generate ./server/web does (its generator here,
# with this checkout's pnpm).
if [ "${VL_RH_TAILNET_BROWSER:-}" = 1 ]; then
  docker run --rm --name "vl-rh-$run-webgen" -u "$(id -u):$(id -g)" -e HOME=/tmp -e CGO_ENABLED=0 \
    -e GOCACHE=/gocache -e GOMODCACHE=/gomod -v "$gocache:/gocache" -v "$gomodcache" \
    -v "$gomod/..:/src" -v "$root/bin:/out" -w /src/go golang:1.27.4 go build -buildvcs=false -o /out/webgen ./server/web/build
  (cd "$gomod/server/web" && "$root/bin/webgen")
  rm -f "$root/bin/webgen"
fi
# varlatchd as the release builds it (no tags) for a run that never
# reverses (VL_RH_ONLY bundle, kill or setup: the published forward half);
# with the rehearsal tag for one that does, since a release's varlatchd
# starts no reverse from schema 11 on (daemon reverseRefusal).
daemon_tags=rehearsal
case "${VL_RH_ONLY:-}" in bundle | kill | setup) daemon_tags= ;; esac
docker run --rm --name "vl-rh-$run-build" -u "$(id -u):$(id -g)" -e HOME=/tmp -e CGO_ENABLED=0 -e DAEMON_TAGS="$daemon_tags" \
  -e GOCACHE=/gocache -e GOMODCACHE=/gomod -v "$gocache:/gocache" -v "$gomodcache" \
  -v "$gomod/..:/src" -v "$root/bin:/out" -w /src/go golang:1.27.4 sh -c '
    go build -buildvcs=false -tags rehearsal,crashpoint -o /out/varlatch ./cmd/varlatch &&
    go build -buildvcs=false -tags "$DAEMON_TAGS" -o /out/varlatchd ./cmd/varlatchd &&
    go build -buildvcs=false -o /out/enrollpasskey ./server/auth/authtest/enrollpasskey &&
    go test -buildvcs=false -c -tags rehearsal -o /out/rehearsal.test ./test/rehearsal/'
# The sync case's platform stand-ins (VL_RH_SYNC=fakes), beside the
# binaries: the runner sees the run's directory, not this checkout.
cp "$gomod/../scripts/conformance/lib/platform-fakes.cjs" "$root/bin/platform-fakes.cjs"
release=$(cd "$release" && pwd)
pass=(VL_RH_PROFILE VL_RH_TARGET VL_RH_INGRESS VL_RH_PUBLIC_NAME VL_RH_PUBLIC_BIND VL_RH_SOURCE VL_RH_KILL VL_RH_SYNC
  VL_RH_CONTINUE_DIR VL_RH_GO_IMAGE VL_RH_COOLIFY_SOURCE_DIR VL_RH_PAUSE_TIMEOUT VL_RH_SEED VL_RH_SEED_VALUES
  VL_RH_KEEP VL_RH_ONLY VL_RH_MEMORY VL_RH_MEMORY_MARGIN_MIB VL_RH_RESTORE_BEK VL_RH_RESTORE_KEK VL_RH_BUNDLE_OUT VL_RH_RESTORE_READ
  VL_RH_AUDIT_ROWS VL_RH_AUDIT_RANDOM VL_RH_NAMES VL_RH_TAILSCALE_OAUTH_FILE VL_RH_TAILSCALE_AUTH_KEY_FILE VL_RH_TAILSCALE_TAILNET VL_RH_TAILNET_BROWSER VL_RH_COOLIFY_TARGET VL_RH_GIT_NAME)
if [ "$profile" = box ]; then
  # On the box: as root on the host, real systemd, the target under a
  # root-owned path; the run's files handed back to the sudo user after.
  cd "$root/work"
  VL_RH_RUN=$run VL_RH_RELEASE_DIR=$release VL_RH_BIN=$root/bin VL_RH_WORK=$root/work VL_RH_REPORT=$root/report VL_RH_TS=$ts \
    VL_RH_TARGET_ROOT="$target_root" VL_RH_PAUSE_BUDGET=$pause_budget \
    "$root/bin/rehearsal.test" -test.v -test.timeout "$test_timeout" -test.run '^TestRehearsal$' 2>&1 | tee "$root/report/test.log"
  exit "${PIPESTATUS[0]}"
fi
# On a workstation the test binary runs as root, as varlatch migrate does
# on a real host (it reads the bundle the TypeScript container writes, mode
# 0600, as uid 999): in a runner of this run's own, on the host's network
# (the installations' ports are on loopback), driving the host's Docker
# through its socket, every path mounted where it is on the host.
docker build -q -t "$runner" -f "$here/runner.Dockerfile" "$here" >/dev/null
runner_built=1
envs=()
for v in "${pass[@]}"; do envs+=(-e "$v"); done
# The runner's image has no CA certificates. Against Tailscale's own control
# plane migrate calls its API, so it gets this host's; every other case trusts
# the run's CA alone (SSL_CERT_FILE), as before.
roots=()
system_roots=$(readlink -f /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true)
if [ -n "${VL_RH_TAILSCALE_OAUTH_FILE:-}" ]; then
  [ -f "$system_roots" ] || { echo "no /etc/ssl/certs/ca-certificates.crt on this host: the Tailscale API cannot be reached" >&2; exit 1; }
  roots=(-v "$system_roots:/etc/ssl/certs/ca-certificates.crt:ro")
fi
docker run --rm --name "vl-rh-$run-test" --network host -u 0 -v /var/run/docker.sock:/var/run/docker.sock \
  ${roots[@]+"${roots[@]}"} \
  -v "$root:$root" -v "$release:$release:ro" -v "$ts:$ts:ro" ${mounts[@]+"${mounts[@]}"} -w "$root/work" \
  -e VL_RH_RUN="$run" -e VL_RH_RELEASE_DIR="$release" -e VL_RH_BIN="$root/bin" -e VL_RH_WORK="$root/work" \
  -e VL_RH_REPORT="$root/report" -e VL_RH_TS="$ts" -e VL_RH_TARGET_ROOT="$target_root" "${envs[@]}" \
  "$runner" "$root/bin/rehearsal.test" -test.v -test.timeout "$workstation_timeout" -test.run '^TestRehearsal$' 2>&1 | tee "$root/report/test.log"
