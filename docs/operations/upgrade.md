# Upgrading

This page covers upgrading Linux systemd installations (`install.sh --server`)
and container installations run by the launcher in
[managed mode](#upgrading-a-container-managed-mode). On a container in `pinned`
mode, upgrade by changing the pinned image digest:
[Upgrading by digest](../self-hosting/docker-and-coolify.md#upgrading-by-digest).
Still on 0.23.1? [Migrate to 0.50](migrate-to-0.50.md) first.

## Upgrade

```sh
sudo varlatch upgrade --check   # is there a newer release? Upgrades nothing
sudo varlatch upgrade           # to the newest release
```

Name a version to choose one, as in `sudo varlatch upgrade 0.50.1`. A
prerelease needs `--prerelease`. Without a terminal, add `--yes`.

The command:

1. Downloads the release's binaries, and checks that the release workflow
   signed `SHA256SUMS` for that version, and that each file matches it.
2. Shows both versions, where the changes are described, and whether you
   can go back without losing anything. Then it asks.
3. Takes an encrypted snapshot of the database, in
   `/usr/local/lib/varlatch/snapshots`
   ([how long it is kept](#what-is-kept)).
4. Stops `varlatchd`, updates a copy of the database, and puts the new
   binaries and the copy in place.
5. Starts the new release **held**: it answers `503` to everything except
   `/healthz` and does nothing in the background, while the command checks
   its health.
6. When the checks pass, it opens. When one fails, the previous binaries and
   the database from before the upgrade are put back, and the previous
   release serves.

From the stop until it opens, for some seconds, the installation does not
answer, so no change is accepted that going back would lose.

It needs root, and no keys from you. It never goes to an older release. It
refuses, before it touches the binaries or the database, when something
other than root could change the binaries or the directories it works in,
when a disk is too small, and when what it writes could not be made to
survive a power cut.

When the new release is not rollback-safe, the command says so and asks;
without a terminal it needs `--accept-not-rollback-safe`, and `--yes` is
not enough. While a migration's
[rollback window](migrate-to-0.50.md#the-rollback-window) is open, an
upgrade that would end it needs `--end-rollback-window` the same way. The
window closes as soon as you confirm, before those checks and before the
upgrade: one that is refused, fails or is undone does not open it again.

It refuses while the installation is held after a
[restore](backup.md#restore-on-a-fresh-host-or-retry-an-interrupted-restore)
([resume](backup.md#restore-on-a-fresh-host-or-retry-an-interrupted-restore)
first) or while a [Root KEK rotation](key-rotation.md) is open (finish or abort
the rotation first).

## If an upgrade is interrupted

After a reboot, a power cut, or a killed command, run it again:

```sh
sudo varlatch upgrade
```

It finishes the upgrade when the record says that its checks passed, and
undoes it otherwise, before anything else. What happens until you run it
depends on how far the upgrade was:

- **Before the stop,** the previous release serves as before.
- **From the stop until the checks passed,** `varlatchd` does not start, or
  is held and answers `503` to all but `/healthz`: what is in place may be
  half of each release. A reboot does not change that.
- **Once the checks are recorded as passed,** the new release serves after a
  reboot, also before you run the command, which then only finishes up.

`sudo varlatch doctor` and `sudo journalctl -u varlatchd` say which upgrade
is not over.

The upgrade is recorded in `/etc/varlatch/upgrade.json`. Never remove or edit
that file to get `varlatchd` started: it is what says which database is the
right one. Move it only where the command prints that step.

When it cannot go on, it says what is left and what to do. Follow what it
prints, in order, and **stop at the first command that fails**: the ones
after it count on it.

- **The undo did not complete.** `varlatchd` does not start until it does.
  Put right what the message names, a full disk for example, and run the
  command again.
- **The record is damaged.** If a newer `varlatch` wrote it, run that one's
  `upgrade` instead. Otherwise the command prints what there is, in this order:

  1. commands that say whose each database is, how far its history goes, and
     which release last changed its schema;
  2. the way on with the database in place;
  3. for each database kept beside it, with its date, the way back to it and
     its release.

  Run the first ones, and replace nothing until you know which database is the
  right one. A kept one may be an old copy, and a longer history alone does not
  make it right: a rollback replaces such a one on purpose. Where a command has
  `<release>`, put in the release that database is of. Nothing is overwritten:
  what stood in place is moved beside the kept one. With no database in place,
  start no `varlatchd` until one is back: it would make an empty one.
- **`varlatchd` is held and the record is gone.** Once no `varlatch upgrade`
  runs, `sudo systemctl restart varlatchd` serves the database in place.
- **The upgrade began with 0.50.0-rc.2 or rc.3** and its database was already
  in place: it is finished when the new release's checks pass. Otherwise both
  databases are kept, and the command prints the commands for either way.

## Go back

`varlatch upgrade` goes back by itself when the new release fails its
checks. Later, from a release that serves:

```sh
sudo varlatch upgrade --rollback
```

It returns to the release the last upgrade came from, with that release's
kept binaries. It first shows what that means for the database, and asks:

- **The database stays, with every change made since,** when the release you
  leave declared itself rollback-safe for the one you return to, and that one
  opens the database as it is.
- **Otherwise the snapshot from before the upgrade is restored, and every
  change made since it was taken is lost.** Before it asks, it shows how many
  recorded changes that is, by type, and the newest of them; the revocations,
  removals, rotations, replacements, deletions and freezes it takes back come
  first, up to 200 of them. It cannot list everything: sessions that ended
  since are valid again, and sign-ins, pending approvals and delivery
  positions go back too. Without a terminal it needs `--accept-data-loss`;
  `--yes` is not enough.

**When it says that the snapshot is restored, answer no,
[close every way in](backup.md#keep-clients-away), and run it again.** The
previous release serves as soon as its checks pass, and whatever was revoked
since the snapshot can read and write again until you revoke it again.

Like an upgrade, a rollback is held until its checks pass, is undone when one
fails, and is finished or undone by `sudo varlatch upgrade` when it was
interrupted. An undone one can be run again.

After a snapshot was restored, the command prints what to do again,
revocations first. The installation is **held**, as after any
[restore](backup.md#restore-on-a-fresh-host-or-retry-an-interrupted-restore):
it serves whoever reaches it, and what it would deliver or destroy on its own
waits. When you have gone through the list, resume, then open the ways in
again:

```sh
sudo varlatch admin restore resume
```

There is one step back. After a rollback, or an upgrade that was undone,
there is nothing to roll back: to go further back, restore an
[archive](backup.md#put-an-archive-back-on-the-same-host), which brings back
the database and leaves the installed binaries. It refuses when the kept
binaries are gone or are not the recorded ones; when it would restore the
snapshot, the same for the snapshot; while a [Root KEK rotation](key-rotation.md)
is open; and while a backup, a migration or a restore holds the installation.
Rolling back past 0.53.0 on an installation that has already rotated its Root
KEK prints a warning because older releases leave newly created Organizations
labelled with version 1; see
[Upgrades and rolling back past 0.53.0](key-rotation.md#upgrades-and-rolling-back-past-0530).

### With encrypted keys

`varlatch upgrade` and `--rollback` work the same when the server keys are
[encrypted with the TPM](../self-hosting/operate.md#encrypting-the-keys-with-the-tpm).
A release from before that feature cannot open them: a rollback to one refuses
and changes nothing.
[Go back to plain key files](../self-hosting/operate.md#going-back-to-plain-key-files)
first.

### To a release before 0.51.0, with limited OIDC bindings

Releases before 0.51.0 do not know the limits of an OIDC binding
(`exerciseOnly`, `runIdClaim`, `singleExchange`): they would read them as one
more claim a token must carry. From 0.53.0, a rollback to such a release
refuses while a limited binding is live, says how many there are, and changes nothing; it
counts them again after it stops `varlatchd`. Revoke them first, and create
them again after the next upgrade to 0.51.0 or later. See
[CI and machines](../reference/ci-and-machines.md).

### To a release before 0.50.0-rc.4

Those releases cannot read a rollback's record, so the command refuses and
prints the commands to run by hand, each on a line of its own, with your
paths in them, and how to go back on each. They restore the snapshot: every
change made since it was taken is lost, and no list of them is printed.

Nor can those releases read an archive that 0.50.0-rc.4 or later made, which is
compressed: they answer `Unsupported archive format`. Keep one they made
themselves.

Those releases have no hold after a restore. Once the last command starts
`varlatchd`, revoked credentials work again, and its background work runs at
once, as the snapshot has it: webhooks, sync, audit exports, and an
organization deletion that is due, even one cancelled since. None of that can be
put right before that start. So, before the first command:

1. [Close every way in](backup.md#keep-clients-away).
2. When something in the snapshot must not be delivered or deleted, do not go
   back this way.

Run the commands in order, and **stop at the first one that fails**. They
disable the service first: an earlier release would otherwise start, after a
reboot, on what is half done.

## What is kept

Each upgrade keeps its snapshot, and a rollback that restored one keeps the
database it replaced, in `/var/lib/varlatch/upgrades`. The next upgrade
removes what is older than 30 days, but never what belongs to the last change
on record, or to the upgrade that change went back on. So they stay longer
when you do not upgrade.

What these files are, in `upgrades/<id>/`:

- `snapshot.vltbak` is a backup archive, encrypted with the backup key.
- `db/` and `original/` are **plain database files**, as the data
  directory's own: the copy that gets the new schema, and the database as
  the stopped release left it. Secret values in them stay encrypted under
  the Root KEK, but names, people, the audit log and every other record
  can be read. They exist only while an upgrade runs: once it is over,
  successful or rolled back, they are removed.
- After a rollback, `original/` stays: it is the database the rollback
  replaced, kept so that nothing written after the upgrade is lost.

Once you know you do not need it, remove a rollback's `original/` by hand,
while no `varlatch upgrade` runs (`varlatchd` may run):

```sh
sudo rm -r /var/lib/varlatch/upgrades/<id>/original
```

## Newer releases in the dashboard

On a systemd host the dashboard never upgrades Varlatch itself, and neither
`varlatchd` nor the browser looks for releases.
`sudo varlatch upgrade --check` on the host does. It records what it found,
and Installation Admins see it under **Installation settings**, then
**Release**. On a host where you [allow it](#upgrading-from-the-web-app), the
dashboard can ask the host to upgrade to the next release; the host decides
and acts. In a container in `managed` mode, `varlatchd` looks once a day, and from
**0.63.1** **Check now** on that tab makes it look at once.

When it finds a newer release, it also downloads that release's
`SHA256SUMS`, its signature, `release.json` and `varlatchd-image.txt`, and
verifies them as an upgrade would: signed by the release workflow for that
version's tag, each file matching. It records what they declare (the schema,
whether the release is rollback-safe and against which release that was
checked, its image by digest) in `release-target.json` beside the check's
record, or why they could not be verified, which it also says on standard
error. A check that finds no newer release downloads nothing more. `--json`
prints the result for a script.

When the newest release skips some, the check verifies the releases in between
the same way and records them in `release-path.json`. The Release tab then
names the next release, and its commands are for that one: each release is
checked only against the one before it. When one in between cannot be verified,
the tab says to upgrade one release at a time and names none. After each
upgrade the tab names the one after it from the same record. The pre-flight
checklist and the **Upgrade** button are for the next release too.

The Release tab shows how `varlatchd` runs (the systemd unit, or the
container image), the [pre-flight checklist](#the-pre-flight-checklist),
and the exact commands for this installation: on a systemd host
`sudo varlatch upgrade <version>`; for the image, the verified digest, the
`admin schema status` check and the redeploy steps for Coolify and for
Docker. What the check recorded is for display only: the upgrade verifies
the release again from scratch.

Every upgrade `varlatch upgrade` makes is recorded in the installation's
audit log as `installation.upgraded`, once, by the release it upgraded to:
from, to, the upgrade's id in `/etc/varlatch/upgrade.json`, the new
binaries' SHA-256 as the signed `SHA256SUMS` gave them, the pre-upgrade
snapshot's archive, when it started and ended, and `source: host`.

## Scheduling the release check

[`sudo varlatch upgrade --enable-web`](#upgrading-from-the-web-app)
installs and enables the timer below for you. Without it, nothing schedules
the check: run it once a day, as its own job, so that GitHub being
unreachable fails nothing else.

On a systemd host, a timer runs it daily at a random time in its first
hour, and at the next boot when the host was off then. Create the two
units:

`/etc/systemd/system/varlatch-release-check.service`

```ini
[Unit]
Description=Varlatch release check (varlatch upgrade --check)
Documentation=https://docs.varlatch.com/operations/upgrade/
Wants=network-online.target
After=network-online.target varlatchd.service

[Service]
Type=oneshot
User=root
NoNewPrivileges=yes
PrivateTmp=yes
ExecStart=/usr/local/bin/varlatch upgrade --check
```

Keep `NoNewPrivileges=yes` out of this unit if you add settings that
install a system call filter (`ProtectKernelModules=`, `ProtectClock=`,
`RestrictRealtime=`, `LockPersonality=`, `SystemCallFilter=` and the
like): on some hosts the two together keep `varlatchd admin` from becoming
the data directory's owner, and the check records nothing.

`/etc/systemd/system/varlatch-release-check.timer`

```ini
[Unit]
Description=Daily Varlatch release check

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

Then enable the timer, and run the check once now:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now varlatch-release-check.timer
sudo systemctl start varlatch-release-check.service
```

`systemctl list-timers varlatch-release-check.timer` shows the next run, and
`journalctl -u varlatch-release-check.service` what the last one said.

Or with cron, as the file `/etc/cron.d/varlatch-release-check` (standard
output is dropped; a warning on standard error is mailed or logged, as cron
does):

```text
17 4 * * * root /usr/local/bin/varlatch upgrade --check > /dev/null
```

For a container in `pinned` mode, schedule the same check on the Docker host,
in the running container, with the same cron file (or a Coolify scheduled task
that runs `varlatch upgrade --check` in it):

```text
17 4 * * * root docker exec <container> varlatch upgrade --check > /dev/null
```

In a container running in [`managed` mode](#upgrading-a-container-managed-mode),
`varlatchd` runs the daily release check automatically under the
[outbound policy](../reference/outbound-policy.md), so no host cron job is
needed. To look at once, press **Check now** under **Installation settings**,
then **Release**.

## The pre-flight checklist

When a newer release is known, the Release tab checks, line by line, what
stands between this installation and it. Each line passes, fails or is
unknown, and each failure says what to do:

1. **The release check** ran in the last 36 hours (a daily schedule and its
   slack) and verified the release. A check that never ran, or last ran
   longer ago, fails: [schedule it](#scheduling-the-release-check). So does
   a last check that failed, or one that recorded no verification (a
   `varlatch` before this release ran it). A release whose signature or
   checksums do not verify fails with that: do not install it, and
   [verify it by hand](verify-release.md).
2. **A backup destination** is configured (`backup_destination`), and the
   last backup was delivered there in the last 24 hours
   ([S3-compatible destinations](backup.md#s3-compatible-destinations)).
   With the hosted backup service as the only destination, a one-click
   upgrade on a host also asks for a read credential
   ([Hosted backup](hosted-backup.md#the-web-upgrade-on-a-hosted-only-installation)).
   In container `managed` mode, `backup_destinations_file` and its write
   credentials must each live on a read-only mount, the configuration mount
   (`/etc/varlatch`) or the keys mount (`/keys`), never on `/var/lib/varlatch`
   or `/var/lib/varlatch-runtime`. With no off-site copy the upgrade can
   check (no destination, or a hosted-only or upload-only one), you can
   [upgrade without one](#upgrading-without-an-off-site-copy).
3. **Both keys** have a Custody Attestation
   (`varlatchd admin custody attest`).
4. **Free space** in the data directory for the snapshot and the database
   copy: about twice the database, plus 64 MiB. In container `managed` mode,
   the runtime volume (`/var/lib/varlatch-runtime`) also needs space for the
   release and snapshot copy (the database size plus 70 MiB).
5. **Nothing in the way:** no upgrade or rollback that is not over, no
   restore hold, no maintenance, no open Root KEK rotation, and no open
   migration rollback window that the release would end. In container `managed`
   mode, this also checks that the target is not in `undone` and not below the
   launcher's `floor`.
6. **Rollback-safe for this release:** the release declares itself
   rollback-safe, checked against exactly the release this installation
   runs, and this release opens the upgraded database. A release declares
   that only for the one before it, so on an installation that is more than
   one release behind this line is about the next release. When the releases in
   between are not known, it is about the newest one and fails ("0.52.0 was checked against 0.51.1, not
   0.51.0: upgrade one release at a time"). Going one release at a time,
   `sudo varlatch upgrade <version>` for each, oldest first, keeps each step
   rollback-safe where each release declares it. In container `managed` mode,
   an irreversible step can pass this line once
   [`VARLATCH_RELEASES_ACCEPT=<version>`](#approving-an-irreversible-upgrade)
   is set and unused.
7. **The host helper or container launcher:** on a systemd host, the host
   helper is installed
   ([`sudo varlatch upgrade --enable-web`](#upgrading-from-the-web-app)),
   accepts requests, and its heartbeat comes from the last release check. On a
   container in `managed` mode, the `launcher` line takes its place and checks
   the mode, Landlock ABI 3+ sandbox, runtime volume, record,
   `minimumLauncher`, and trust state.

The checklist judges; it starts nothing. `varlatch upgrade` refuses for
itself what it must, whatever the checklist says.

## Upgrading from the web app

On a systemd host you can let Installation Admins upgrade to the next
release from the dashboard. The dashboard only asks; a helper on the host,
which you install, checks everything again and runs the same upgrade as
`sudo varlatch upgrade`. It is off until you turn it on:

```sh
sudo varlatch upgrade --enable-web    # allow it
sudo varlatch upgrade --disable-web   # stop allowing it
```

`varlatch setup` asks the same question at its end, with no as the default.

### What `--enable-web` installs

- `/var/lib/varlatch-upgrade/taken`, a directory only root can read. It
  must be on the same file system as the data directory
  (`/var/lib/varlatch`), because taking a request is a rename; otherwise
  `--enable-web` refuses.
- In `/etc/systemd/system`, all run as root, each a oneshot with a private
  `/tmp`, no access to home directories, no kernel module, kernel log,
  tunable, clock or host name changes, and no core dump. They do not set
  `NoNewPrivileges`: together with those kernel settings it kept
  `varlatchd admin` from becoming the data directory's owner on some
  hosts, and a unit that is root with every capability gains nothing from
  it:
  - `varlatch-upgrade.path` and `varlatch-upgrade.service`: when
    `varlatchd` writes a request, the service runs
    `varlatch upgrade --from-request`. Nothing listens, and nothing runs
    between requests.
  - `varlatch-upgrade-recover.service`: at boot, after `varlatchd`, it
    runs `varlatch upgrade --recover`, which finishes or undoes an
    interrupted upgrade, so the installation does not stay unavailable
    until someone logs in.
  - `varlatch-release-check.timer` and its service: the
    [daily release check](#scheduling-the-release-check), run once right
    away. Each run also records that the helper is there (its heartbeat),
    which the [pre-flight](#the-pre-flight-checklist) checks.
- `/etc/varlatch/web-upgrade.conf`, which says that requests are accepted,
  and nothing else.

`--enable-web` writes `web-upgrade.conf` last, once the units are enabled;
if a step fails, it removes what it installed and says so, so the host never
claims to accept requests that nothing takes. `--disable-web` removes
`web-upgrade.conf` and the units. Both refuse while the helper is taking or
running a request. `--disable-web` does not stop a boot recovery that is
running: it finishes or undoes its upgrade first. The taken requests stay in
`/var/lib/varlatch-upgrade/taken` as a record. Without the helper, the
dashboard shows the commands to run, whatever an admin clicks.

### When the helper cannot take a request

The helper can fail before it takes a request: `varlatchd`'s configuration
names no data directory it can use, the `upgrade-request` directory was
replaced by a link, or `/var/lib/varlatch-upgrade/taken` is no longer
root's alone. The request then stays where it is. The helper records the
problem in its heartbeat, so the pre-flight's helper line says it and the
**Upgrade** button goes away, and it tries again once a minute until
`varlatchd` removes the request when it expires, 10 minutes after it was
made. `sudo journalctl -u varlatch-upgrade.service` says what failed. Put
it right, then clear the problem with a release check:

```sh
sudo systemctl start varlatch-release-check.service
```

If the helper fails again and again at once (its binary is missing, for
example), systemd stops starting it once it hits the service's start limit
(20 starts in 10 minutes), and no request is taken until you reset it.
`sudo varlatch doctor` reports that as `release.web-upgrade-units`. Once
you have put the cause right:

```sh
sudo systemctl reset-failed varlatch-upgrade.service varlatch-upgrade.path
sudo systemctl start varlatch-upgrade.path
```

### What happens when an admin asks

The **Upgrade** button appears only when every line of the
[pre-flight checklist](#the-pre-flight-checklist) passes, and only for one
step: the next release, when it declares itself rollback-safe for the
release you run. On a host that is several releases behind, that is the
first release on the way to the newest; when it is done, the tab offers the
one after it, with an approval of its own (**One by one**). **All together**
goes through several with one approval: see
[Several releases with one approval](#several-releases-with-one-approval).

1. The admin confirms, with the downtime shown, and approves with a
   trusted passkey and its PIN, fingerprint or face. The approval is for
   that exact request (this installation, from this release, to that one,
   its id) and is used once, within 2 minutes. A passkey added from a
   signed-in session and never confirmed cannot approve it.
2. `varlatchd` writes the request (only a version, its id, who asked, and
   when it expires, 10 minutes later) into its data directory. One request
   is pending at a time; any Installation Admin can cancel it until the
   host takes it.
3. The helper takes it, by moving it into its own directory, and reads it
   as untrusted input. It refuses, and says why, when the request expired,
   the host does not accept requests, the version is a prerelease or not
   newer, it is neither the newest release nor the next one on the way to it
   (it asks GitHub again itself, and reads that way from the signed
   releases), the
   release is not rollback-safe for this one, it would end a migration's
   rollback window, the host already undid an upgrade to that version (or
   rolled back from it), another upgrade or rollback is not over, the
   installation is held after a restore, a maintenance gate is set, or no
   backup destination is configured.
4. It verifies the release as `sudo varlatch upgrade` does, from the
   pinned repository and signing identity, and runs the same steps with no
   override: no `--accept-not-rollback-safe`, `--end-rollback-window` or
   `--prerelease`.
5. Its snapshot is made with `admin backup run --json --verify-remote`:
   uploaded to your backup destination and downloaded back and checked,
   while Varlatch still serves. If that fails, the upgrade ends before
   anything stops. When the hosted backup service is your only
   destination, the admin pastes a Download Token or the Archive Read Key
   for that one upgrade, after the passkey approval; `varlatchd` holds it
   in memory only and the helper never sees it
   ([Hosted backup: the web upgrade](hosted-backup.md#the-web-upgrade-on-a-hosted-only-installation)).
6. Every signed-in dashboard is told that Varlatch restarts. It is
   unavailable for about a minute; CLI commands, Brokers and syncs that run
   then fail or wait, and webhooks and syncs catch up after.
7. When the new release's health checks pass, it opens; when one fails, the
   previous release serves again, and the dashboard says which check
   failed.

The admin's tab shows each step. The audit log records
`installation.upgrade_requested`, `installation.upgrade_cancelled` (by an
admin, or when the request expired), `installation.upgrade_cancel_too_late`,
`installation.upgrade_refused` (with the reason's class),
`installation.upgrade_backup_verified` (hosted-only: the pasted read
credential's check of the pre-upgrade archive, its result),
`installation.upgraded` (with the request's id and `source: web`) and
`installation.upgrade_undone`.

### Several releases with one approval

When a host is several releases behind, **All together** in the Release tab
covers 2 to 10 releases with one passkey approval that names each: up to the
first that needs a restore to go back from, or its own confirmation. `varlatchd`
then writes one request after the other. The helper takes each as any other
request, with its own verification, off-site backup, health checks and undo,
and Varlatch serves again in between. No other upgrade is accepted meanwhile.

Just before each request, `varlatchd` verifies that release's signed
`SHA256SUMS` itself and compares it with the approved one, so it must reach
GitHub and Sigstore under its
[outbound policy](../reference/outbound-policy.md). The rest is given up, and
the tab says why, when:

- a step is refused, undone, cancelled or fails, or the helper does not take
  its request within 10 minutes;
- the person who approved it is no longer an Installation Admin;
- a release does not verify, or is not the one that was approved;
- an upgrade from the terminal, a rollback or a restore changes in between what
  the host runs;
- a pre-flight line does not pass, or GitHub cannot be reached, for five
  minutes;
- two hours have passed since the approval.

You can cancel it on the way: a step that the host already took goes on, and no
step follows. Afterwards you can go back to the release before the last step
only; going further back means restoring a backup.

It is not offered when the hosted backup service is your only destination: each
upgrade then needs a read credential, which `varlatchd` holds in memory for one
request only. Go one by one there.

A version the host undid is not offered again from the web: run
`sudo varlatch upgrade` after reading why (`sudo cat
/etc/varlatch/upgrade.json`), which also clears it. A newer release is
offered again as usual. Going back (`--rollback`) is not offered from the
web.

### Trust model

The web app never upgrades anything, and `varlatchd` gains no privilege:
it can only write a request that names a version, in its own data
directory. The helper decides everything else itself: which release is the
newest and which one is next, from the pinned repository; whether it is signed by the release
workflow; whether it is one rollback-safe step; whether a backup reached
your destination and checks out. What `varlatchd` recorded (the release
check, the request's status, the helper's heartbeat) is display only: a
forged file can make the button appear, never make an upgrade happen.

The helper cannot check the admin's passkey itself: the passkeys are in the
database `varlatchd` controls. So a compromised `varlatchd` can file a
request no admin made. What it gets is bounded: an upgrade to the next
genuine, signed release, one step from the installed one and rollback-safe
for it, with a backup first and the undo armed. On a host that is several
releases behind it can file those steps one after the other, up to the newest
release; going back over more than the last one needs a restore. A compromised browser
session gets less: every request needs a fresh passkey approval for it.
The actor recorded with a request is as trustworthy as `varlatchd`; the
releases, the outcome and the snapshot in `installation.upgraded` and
`installation.upgrade_undone` come from root's journal.

## Upgrading a container (managed mode)

The single-container image (`ghcr.io/varlatch/varlatchd`) runs a small PID 1
**launcher** (`/opt/varlatch/launcher`) that verifies and supervises
`varlatchd`. In `managed` mode, the launcher keeps verified releases, its
record, its security floor, and its pre-upgrade snapshots on a separate
runtime volume (`/var/lib/varlatch-runtime`) that `varlatchd` cannot write to
under Landlock. You can then upgrade from the Release tab or with
`varlatch upgrade --remote` without editing image digests, touching the Docker
socket, or running commands on the host for each release.

### Pinned versus managed mode

Set the mode in `varlatchd.conf` (mounted read-only at
`/etc/varlatch/varlatchd.conf`):

```ini
releases = managed   # or pinned (the default when unset)
```

- **`pinned`** (default when `releases` is unset): the launcher verifies and
  runs the seed release baked into the container image. Upgrades deploy a new
  image by digest
  ([Upgrading by digest](../self-hosting/docker-and-coolify.md#upgrading-by-digest)).
- **`managed`**: the launcher runs the release recorded in
  `/var/lib/varlatch-runtime/record.json` and accepts upgrade and rollback
  requests from inside Varlatch. It requires:
  - Linux 6.2 or later with the Landlock LSM active (Landlock ABI 3 or later)
    and Docker Engine 23.0 or later;
  - a separate, writable, executable volume mounted at
    `/var/lib/varlatch-runtime` (not `noexec`, separate from `/var/lib/varlatch`,
    supporting directory `fsync`).

If the sandbox or runtime volume is missing in `managed` mode, the launcher
refuses to start `varlatchd` and stays up so you can inspect the reason; it
never silently falls back to `pinned`. Because the launcher waits instead of
exiting on a refusal, Docker's `restart: unless-stopped` never fires. The
launcher also reads environment variables and `varlatchd.conf` only at start,
and `docker restart` does not remount a single-file bind of `varlatchd.conf`:
after changing any environment variable or `varlatchd.conf`, **recreate** the
container (Coolify: **Redeploy**; Compose:
`docker compose up -d --force-recreate`; plain Docker: remove and recreate with
`docker run`), rather than running `docker restart`.

Inside the container, `/opt/varlatch/varlatchd` and `/opt/varlatch/varlatch`
are shims to the launcher that verify and run the active release while taking
the operation lock shared. The image's `HEALTHCHECK` runs
`/opt/varlatch/launcher health`. The launcher itself comes from the image: an
upgrade from the Release tab leaves it as it is, and only redeploying the
container on a newer image replaces it.

To check which mode a container runs:

- **Dashboard:** open **Installation settings**, then **Release**. It shows
  `Container, managed by the launcher.` or `Container, pinned image.`.
- **API:** `GET /v1/installation/release` returns `launcherMode` (`"managed"`
  or `"pinned"`) and a `launcher` summary.
- **Launcher status** (works even when `varlatchd` is stopped or refused):

  ```sh
  docker exec <container> launcher status
  docker exec <container> launcher status --json
  ```

- **Doctor** (reports `launcher.mode`, `launcher.version`, `launcher.sandbox`,
  `launcher.runtime`, `launcher.releases`, `launcher.operation`, and
  `launcher.trust`):

  ```sh
  docker exec <container> varlatchd admin doctor
  ```

### Upgrading from the Release tab or with `varlatch upgrade --remote`

Before a managed upgrade can run:

- **Off-host backup destination:** `backup_destinations_file` and the write
  credentials file it names must each live on a read-only mount: the
  configuration mount (`/etc/varlatch`) or the keys mount (`/keys`, as in
  [Docker and Coolify](../self-hosting/docker-and-coolify.md)), never on
  `/var/lib/varlatch` or `/var/lib/varlatch-runtime`. Give absolute paths.
  A symlink may point from one read-only mount to another, but no path on the
  way (a parent directory, a link, a link's target) may be on either writable
  volume. Both must be regular files. The mounts checked are always
  `/etc/varlatch` and `/keys`, wherever `root_kek_file` points. With no
  destination, or a hosted-only or upload-only one, the upgrade can go ahead once you
  confirm upgrading without an off-site copy (see
  [Upgrading without an off-site copy](#upgrading-without-an-off-site-copy)).
- **Custody Attestations:** both `root-kek` and `backup-key` must be attested
  (`docker exec <container> varlatchd admin custody attest --key <root-kek|backup-key> --method <copy|passphrase-escrow|shamir-split>`).
- **Free space:** about twice the database plus 64 MiB on `/var/lib/varlatch`,
  and the database size plus 70 MiB on `/var/lib/varlatch-runtime`.
- **Nothing in the way:** no restore hold, maintenance gate, open Root KEK
  rotation, or active launcher operation.

**From the Release tab:** open **Installation settings**, then **Release**.
When pre-flight shows no failures, click
**Upgrade to `<version>`**, confirm, and approve with a trusted passkey (user
verification).

When the installation is several releases behind, you choose how to go
through them:

- **All together:** one approval for all of them, up to the first release that
  needs its own decision. The dialog lists every step. See
  [Several releases with one approval](#several-releases-with-one-approval-in-a-container).
- **One by one:** an approval for the next release only. After it, the tab
  offers the one after that.

**From the CLI on any signed-in machine:**

```sh
varlatch upgrade --remote                # to the next release
varlatch upgrade --remote --all          # to the newest, one release at a time
varlatch upgrade --remote 0.61.0         # to a specific release
varlatch upgrade --remote --server https://vault.example.com --json
```

Each release is checked only against the one before it, so an installation
that is several releases behind goes through them one at a time. Without a
version, the CLI asks for the newest release instead of the next one in two
cases: you accepted that release with `VARLATCH_RELEASES_ACCEPT`, or the CLI
cannot read the releases in between (it says so, and the server decides).

`--all` shows the releases first, then asks for one passkey approval for all of
them. On a server that cannot do that yet, it asks for one per release. It
stops when a step does not succeed, and before a release that needs a newer
launcher or that you could not go back from without restoring a backup: run
that one by its version. It takes no version, `--json`, `--from-dir`,
`--request-id` or `--approval`, and an assisted run (an AI agent's) upgrades one
release per command instead.

The CLI prints a one-time passkey approval link (opening it on a phone works),
files the request once approved, and follows the launcher's phases across the
server restart until the new release opens. A request expires after 10 minutes
if not claimed and can be cancelled until the launcher enters `stopping`. To
allow prereleases, set `VARLATCH_RELEASES_PRERELEASE=1` on the container.

**Phases you see** (in the Release tab, CLI output, and `launcher status`):

1. **Before stopping (still serving, cancellable):**
   - `claimed`: the launcher copies the staged files into the runtime volume
     and verifies the Sigstore signature, `SHA256SUMS`, hashes, floor,
     `minimumLauncher`, and schema gates.
   - `verified`: the launcher runs a pre-flight backup to your off-host
     destination while Varlatch still serves, so a broken destination fails
     with no downtime. It may take up to 30 minutes: it is slowed down on
     purpose, so the server keeps answering. It is left out when the launcher's
     last operation was the upgrade to the release now running, and that
     upgrade's own snapshot was uploaded to the same destination and read back
     less than 30 minutes ago; the configuration and custody checks still run,
     and so does the snapshot during the stop. A destination that broke since then is
     only noticed at that snapshot, which undoes the upgrade. An irreversible
     step always makes this backup. Without an off-site copy,
     it checks the destination's configuration and the custody attestations and skips the remote backup.
   - `awaiting-approval` (irreversible steps only): pauses before stopping for
     a second passkey approval.
2. **Downtime (server stopped):**
   - `stopping`: tells `varlatchd` to stop (up to 20 seconds grace), stops any
     remaining container processes, and verifies `varlatchd.lock` is free.
   - `stopped`: re-runs the gates offline, takes a fresh trusted offline
     snapshot (`admin backup run --json --verify-remote`), copies it into
     `/var/lib/varlatch-runtime/snapshots/<operation-id>/snapshot.vltbak`,
     verifies that the remote read-back is byte-equal to the local copy, and
     checks it with `admin backup restore --check`. Without an off-site copy,
     the snapshot is taken, kept and checked the same way, with no remote
     read-back.
   - `backed-up`, `copied`, `kept`, `swap-intent`, `swapped`: copies the
     database, migrates the copy with the target binary, sets aside the
     original, and swaps the active database into place.
3. **Held start and commit:**
   - `held`: starts the target held (`503` to all requests except `/healthz`)
     and checks its version, schema, and health over the private channel.
   - `committed`: commits `current`, `previous`, and `floor` in one atomic
     record write, opens traffic, and records `installation.upgraded` in the
     audit log (`source: launcher`).
4. **Automatic undo (if a check fails or the container crashes before `committed`):**
   - `undoing`, `putting-back`, `put-back`, `undo-held`: puts the previous
     database back, starts and checks the previous release, and records the
     failed target in `undone` so it is not offered again.
   - `undo-blocked`: undo could not finish (for example a full disk). No child
     starts; inspect `docker exec <container> launcher status`, fix the cause,
     and restart the container to retry recovery.

To retry a version that was previously undone after fixing the cause, clear it:

```sh
docker exec <container> launcher clear-undone <version>
```

Waiting for a newer release doesn't help: the releases after the undone one go
through it. If that release itself keeps failing, `VARLATCH_RELEASES_ACCEPT`
with a newer version skips it, as an
[irreversible upgrade](#approving-an-irreversible-upgrade).

**Expected downtime:** Varlatch is unavailable from `stopping` until the new
release passes its held checks and opens. Because the trusted offline snapshot,
remote upload, and byte-equal read-back run while `varlatchd` is stopped,
expect about a minute (or longer for a large database or slow bucket). During
that window, `/readyz` fails and CLI commands, Brokers, and syncs fail or wait;
webhooks and syncs catch up afterwards.

### Upgrading without an off-site copy

A managed upgrade normally backs up off the host first. When there is no
off-site destination it can use, the pre-flight's backup line warns instead
of failing, and names why:

- no `backup_destinations_file` is configured;
- the destination is hosted-only: this server may deliver copies there but not
  read them, so the upgrade cannot check that one arrived and can be
  restored; or
- the destination is upload-only (`"uploadOnly": true`), so its write key
  cannot read the copy back.

You can then upgrade without an off-site copy, after confirming it. Varlatch
keeps a backup on this server and goes back on its own if the new release
does not come up. If this server's disk fails during the upgrade, there is
no copy elsewhere.

What stays the same:

- The launcher still takes the offline snapshot into
  `/var/lib/varlatch-runtime/snapshots/<operation-id>/snapshot.vltbak` while
  Varlatch is stopped, and checks it with `admin backup restore --check`.
- It still undoes the upgrade on its own when the new release does not come
  up, and recovers the same way after a crash.
- Custody Attestations, free space and every other pre-flight line must still
  pass.
- An irreversible upgrade still needs `VARLATCH_RELEASES_ACCEPT` and the
  second passkey approval. That approval says there is no off-site copy.

What is skipped: the pre-flight remote backup, the upload, and the remote
read-back. The launcher passes `--local-only` to the offline snapshot command.

A destination file that is misplaced (on the data or runtime volume) or
unreadable is a mistake to correct: it fails the backup line and is never
waived.

**From the Release tab:** click **Upgrade to `<version>`**. The dialog shows
the warning and asks you to type `no off-site copy` before the passkey step.
The phrase is the same for every installation.

**From the CLI:**

```sh
varlatch upgrade --remote --without-offsite-backup           # prints the warning, asks for the phrase
varlatch upgrade --remote --without-offsite-backup 0.62.0
varlatch upgrade --remote --without-offsite-backup --yes     # scripts: no prompt
```

Without a terminal, `--without-offsite-backup` needs `--yes`, and `--json`
needs `--yes` too. The flag goes with an upgrade only: not with `--rollback`,
and not with `--from-dir`.

The confirmation is part of the passkey approval: an approval given for an
upgrade with an off-site copy cannot file one without, and the other way
round. varlatchd accepts the confirmation only while there is no off-site
destination it can use; when there is one, the request is refused
(`offsite-usable`). Without the confirmation, such an upgrade is refused
(`offsite-confirmation-required`). The launcher checks eligibility during
pre-flight and rechecks the waiver immediately before stopping, after any
second approval. A mismatch caught by either check refuses the upgrade while
Varlatch is still serving. If eligibility changes later and the offline
check catches it, the launcher aborts before the swap and starts the current
release again.

The waiver is recorded: the operation and its history in `launcher status`
show `off-site: waived`, the launcher logs a warning once for the operation,
the `installation.upgrade_requested` audit event carries
`withoutOffsiteBackup: true`, and `installation.upgraded` (`source: launcher`)
carries `offsite: "waived"`.

The waiver requires a 0.62.0 or later launcher and a serving `varlatchd`
that supports the waiver request and `admin backup run --local-only`
(also 0.62.0 or later). A managed container continues to serve the release recorded on its
runtime volume when you replace the image. If that recorded release is
older, first use the usual managed upgrade path to reach 0.62.0 or later.
That first upgrade requires a usable off-site destination that supports
read-back. After a waived upgrade, keep the launcher on 0.62.0 or later so
it can read the operation record.

### Several releases with one approval in a container

**All together** in the Release tab, and `varlatch upgrade --remote --all`, use
this. The CLI follows the upgrade to its end; stopping it with Ctrl-C does not
stop the upgrade, which you cancel in the Release tab.

`POST /v1/installation/upgrade-plan` (capability `installation.upgrade-plan`)
takes the container through several releases with one passkey approval. The
approval names every release, and `together` in
`GET /v1/installation/release` lists the ones it can cover: 2 to 10 releases,
up to the first that needs a restore to go back from, a newer image, or its
own confirmation.

Varlatch then upgrades one release at a time. Each step is verified, backed up
and checked as usual, and Varlatch serves again before the next one starts. The
rest is given up, and `GET /v1/installation/upgrade-request` says why (`plan`),
when:

- a step is refused, undone, cancelled or fails;
- the person who approved it is no longer an Installation Admin;
- a release's signed `SHA256SUMS` is not the one that was approved;
- another upgrade, a rollback, a restore or a newer image comes in between;
- a pre-flight line does not pass, or a download fails, for five minutes;
- two hours have passed since the approval.

No other upgrade or rollback request is accepted meanwhile. Cancelling
(`POST /v1/installation/upgrade-plan/{upgradePlan}/cancel`) ends it, and stops
the step under way if the launcher has not stopped Varlatch yet. Afterwards you
can go back to the release before the last step only; going further back means
restoring a backup.

The audit log records `installation.upgrade_plan_approved`, one
`installation.upgrade_requested` for each step (with `planId`), and
`installation.upgrade_plan_ended` with its outcome.

### Bounded versus irreversible steps

The launcher classifies every request as **bounded** or **irreversible**:

- **Bounded:** a single step forward to a newer signed release whose
  `release.json` declares itself rollback-safe for the exact installed release
  (`previous.version` matches `current` and `compatibleFrom` lets the installed
  binary open the upgraded database), does not end an open migration rollback
  window, and does not raise the security floor above `current`; or a single
  fast-path rollback step back to the recorded `previous` release at or above
  the floor. One passkey approval is enough.
- **Irreversible:** any upgrade step where at least one of these is true:
  1. **Skips releases:** the target was checked against a different release
     than the installed one. Going one release at a time keeps each step
     bounded where each release declares itself rollback-safe for its
     predecessor.
  2. **Not rollback-safe:** the target's `release.json` sets
     `rollbackSafe: false` or raises `compatibleFrom` above the installed
     binary's schema version, so the installed release can no longer open the
     database after the upgrade.
  3. **Ends an open migration rollback window:** the target sets
     `endsRollbackWindow: true` while a migration rollback window is still open.
  4. **Raises the security floor above the installed release:** the target's
     `securityFloor` (or the launcher's minimum floor) is higher than the
     installed release, so committing it forbids rolling back to that release.

### Approving an irreversible upgrade

Because `varlatchd` itself checks passkeys, the launcher requires an operator
approval outside `varlatchd`'s reach for any irreversible upgrade:

1. Set `VARLATCH_RELEASES_ACCEPT=<version>` (matching the exact target version)
   as a Coolify environment field or a Compose / `docker run` environment
   variable, then **recreate** the container so the launcher reads it at
   startup (Coolify: **Redeploy**; Compose:
   `docker compose up -d --force-recreate`; a plain `docker restart` does not
   apply new environment variables):

   ```sh
   VARLATCH_RELEASES_ACCEPT=0.61.0
   ```

2. Request the upgrade from the Release tab or with
   `varlatch upgrade --remote <version>` and complete the first passkey
   approval.
3. The launcher verifies the release and runs the pre-flight backup while
   Varlatch still serves.
4. Once the pre-flight backup succeeds, the launcher pauses in phase
   `awaiting-approval` (up to 10 minutes, still serving and cancellable with no
   downtime) and asks for a **second passkey approval** bound to the operation
   id and the verified `from` and `to` release digests:

   > Going back means restoring the backup taken during this upgrade; every
   > change after it would be lost.

   Approve in the Release tab (**Approve with a passkey and continue**) or via
   the second approval link printed by `varlatch upgrade --remote`.
5. After the second approval, the launcher stops Varlatch, takes the verified
   offline snapshot, re-checks `VARLATCH_RELEASES_ACCEPT` and the kept snapshot
   before swapping, upgrades, checks health, and commits.
6. Remove `VARLATCH_RELEASES_ACCEPT` from the container environment and
   recreate the container after the upgrade.

`VARLATCH_RELEASES_ACCEPT=<version>` is **used once**: the launcher records it
as spent in `/var/lib/varlatch-runtime/record.json`, so restarts or retries
never reuse it. Leaving a spent variable in the container environment triggers
a warning in `launcher status` and `varlatchd admin doctor`.

If an irreversible attempt ended **before** `stopping` (for example the
pre-flight backup failed, the request was cancelled, or the second approval
timed out), you can re-arm that version once you fix the cause:

```sh
docker exec <container> launcher clear-accept <version>
```

If an attempt already reached `stopping` (or committed), `launcher clear-accept`
refuses to clear it; remove the variable and wait for a newer release.

### Rolling back a managed container

Fast-path rollback is available from the CLI on any signed-in machine:

```sh
varlatch upgrade --remote --rollback
```

Pass `--server <url>` if you are signed in to more than one server, or `--json`
for machine-readable output.

When the last upgrade was bounded and the recorded `previous` release can still
open the database as it stands, the launcher stops Varlatch, checks the
database offline, starts `previous` held, checks its health, and commits
(`current` becomes `previous`, and `previous` becomes empty). Every change made
since the upgrade stays; nothing is restored. There is one step back.

**When the launcher refuses:** the launcher never restores a database
automatically. It refuses fast-path rollback when no `previous` release is
recorded, when the last upgrade was irreversible, when `previous` is below
`floor` or in `undone`, when `previous` cannot open the database as it is now,
or when a gate blocks it (restore hold, maintenance gate, open Root KEK
rotation, or live limited OIDC bindings when rolling back to a release before
`0.51.0`).

**How to read the refusal:** the CLI error, the Release tab callout, and
`launcher status` name the pre-upgrade snapshot taken during the last upgrade:

- the **snapshot archive id** (`snapshotArchiveId`),
- its **SHA-256** (`snapshotSha256`), and
- its **path** inside the runtime volume:
  `snapshots/<operation-id>/snapshot.vltbak`
  (`/var/lib/varlatch-runtime/snapshots/<operation-id>/snapshot.vltbak`).

**Restoring the pre-upgrade snapshot (`launcher restore <opID>`):** every
change made after the snapshot is lost, and credentials revoked since then
become valid again; read
[Backup and recovery](backup.md#restore-on-a-fresh-host-or-retry-an-interrupted-restore)
and [Keep clients away](backup.md#keep-clients-away) first.

When the pre-upgrade snapshot's `from` release is still in
`/var/lib/varlatch-runtime/releases/` and is at or above `record.floor`, use
the launcher's own restore command with the container **stopped** and the same
volumes mounted. It keeps the launcher's `floor` and release history:

1. Stop the container (in Coolify, stop the resource; in Compose,
   `docker compose stop`).
2. Run `launcher restore <operation-id>` once with the **same image** and the
   same data, keys, config, and runtime volumes mounted:

   ```sh
   docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
     -v /srv/varlatch/data:/var/lib/varlatch \
     -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
     -v varlatch-runtime:/var/lib/varlatch-runtime \
     ghcr.io/varlatch/varlatchd@sha256:<same-image-digest> \
     launcher restore <operation-id>
   ```

   The command takes the exclusive operation lock, refuses if a server or
   another operation is running, verifies the snapshot and its `from` release,
   enforces `record.floor` (never lowering it), writes a durable `restore`
   operation entry before touching the database, runs `from`'s verified binary
   under Landlock for `admin backup restore --in <snapshot>`, and then commits
   `record.current = from` while marking the restored-from release in `undone`
   (so it is not offered again until you run `launcher clear-undone <version>`).
   If interrupted mid-restore, starting the container refuses cleanly
   (`restore-incomplete`) and never serves a half-restored database; stop the
   container and re-run `launcher restore <operation-id>` to finish it.
   `admin backup restore` writes the `installation.restored` audit event
   directly into the restored database (the launcher does not send a separate
   launcher-channel audit message to `varlatchd` on restore; the launcher side
   is recorded in `record.json` under `lastOperation` and logged to stderr as a
   `launcher.restore` INFO event).
3. Start the container (Coolify: **Deploy** or **Redeploy**; Compose:
   `docker compose up -d`; plain Docker: `docker start <container>`). To keep
   clients away while you review post-snapshot changes, start it on an isolated
   loopback-only network first as shown in
   [Restoring a backup in a container](../self-hosting/docker-and-coolify.md#restoring-a-backup-in-a-container).
   The launcher starts `from` from `record.json` with the restore hold active
   (`restore-hold.json`).
4. Inspect and revoke credentials or changes made after the snapshot, end the
   restore hold, and take a fresh backup:

   ```sh
   docker exec <container> varlatchd admin restore resume
   docker exec <container> varlatchd admin backup run
   ```

**Manual fallback (when the `from` release files are gone or older than
`0.60.0`):** if `releases/<from>` is no longer on the runtime volume (or you
are restoring an archive from before `0.60.0`), `launcher restore` refuses and
names the image to use instead. Because `record.json` on the runtime volume
points at the newer `current` release (and `managed` mode without a runtime
volume refuses with `adoption-required`), restore with the previous release's
image in `pinned` mode without `/var/lib/varlatch-runtime`:

1. Stop the container (in Coolify, stop the resource). Put the pre-upgrade
   snapshot `.vltbak` archive in `/srv/varlatch/data/backups/` (use the
   verified copy from your off-host backup destination, or copy
   `snapshots/<operation-id>/snapshot.vltbak` out of the `varlatch-runtime`
   volume).
2. Edit `/srv/varlatch/varlatchd.conf` so it does not set `releases = managed`:
   change it to `releases = pinned`, or **delete the `releases` line** if the
   snapshot's release is older than `0.60.0` (images before `0.60.0` exit with
   status `78` on any `releases` line). Then restore the archive using the
   **previous release's image** (the snapshot's release, pinned by digest) on
   the data directory, **without** mounting `/var/lib/varlatch-runtime`:

   ```sh
   docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
     -v /srv/varlatch/data:/var/lib/varlatch \
     -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
     ghcr.io/varlatch/varlatchd@sha256:<previous-release-digest> \
     admin backup restore --in /var/lib/varlatch/backups/<archive>.vltbak
   ```

3. Start that previous release's image in `pinned` mode (without
   `/var/lib/varlatch-runtime`) on an isolated loopback-only network as shown
   in [Restoring a backup in a container](../self-hosting/docker-and-coolify.md#restoring-a-backup-in-a-container),
   inspect and revoke credentials or changes made after the snapshot, then
   resume background jobs:

   ```sh
   docker exec varlatch-restore varlatchd admin restore resume
   ```

   Tear down the temporary restore container, start that previous image pinned
   (without the runtime volume), and confirm `/readyz` returns `200`.
4. Later, to move back to `managed` mode (on `0.60.0` or later), recreate the
   installation with a **new, empty** `/var/lib/varlatch-runtime` volume,
   `releases = managed` in `varlatchd.conf`, and
   `VARLATCH_RELEASES_ADOPT=seed` for the first start, then remove
   `VARLATCH_RELEASES_ADOPT` and recreate again.

This manual fallback resets the launcher's `floor` (to the higher of `0.60.0-0`
and the adopted seed's `securityFloor`) and discards its previous release
history.

### `minimumLauncher` and `securityFloor`

A release's signed `release.json` (format 3) can declare two fields that the
launcher enforces:

- **`minimumLauncher`:** the oldest launcher version that can run the release.
  If the container's launcher is older, the Release tab pre-flight fails with
  an **Update the container image** notice showing the verified image reference
  and `VARLATCH_VARLATCHD_DIGEST`, and `varlatch upgrade --remote` refuses with
  the same message and digest hint. Deploy the newer container image by digest
  first to update `/opt/varlatch/launcher` (in `managed` mode, the container
  keeps serving the recorded `current` release on the new launcher), then run
  the upgrade from the Release tab or with `varlatch upgrade --remote`.
- **`securityFloor`:** the lowest Varlatch release an installation that commits
  this release may ever run again. The launcher tracks a `floor` in
  `/var/lib/varlatch-runtime/record.json`, raised atomically at commit to the
  highest of the existing floor, the launcher's built-in minimum (`0.60.0-0`),
  and the committed release's `securityFloor`. A release below `floor` never
  runs (not on upgrade, rollback, restart, through a shim, or as a `pinned`
  seed next to a managed record). If a target raises `floor` above the
  currently running release, that upgrade counts as **irreversible** and
  requires `VARLATCH_RELEASES_ACCEPT=<version>` and two passkey approvals.

`record.json` is not stored inside database backups (because `varlatchd` writes
backups). If the runtime volume is deleted, adopting with
`VARLATCH_RELEASES_ADOPT=seed` resets `floor` to the highest of the built-in
minimum and the seed's `securityFloor`; floor history above that is lost.

### Offline and outbound-restricted installs

When the container has no internet access or the
[outbound policy](../reference/outbound-policy.md) denies GitHub, the Release
tab shows an **Offline or outbound-restricted container** notice
(`outboundGitHubDenied: true` in `GET /v1/installation/release`), and
`varlatch upgrade --remote` without `--from-dir` refuses and directs you to
upload the release offline.

Download the release on a machine that can reach GitHub (matching the files in
[Verifying a release](verify-release.md#release-assets)) into one directory:

- `release.json`
- `SHA256SUMS`
- `SHA256SUMS.sigstore.json`
- `varlatchd-<version>-linux-<arch>` (`amd64` or `arm64`, matching the container)
- `varlatch-<version>-linux-<arch>` (`amd64` or `arm64`, matching the container)
- optionally `varlatchd-image.txt` (used locally by the CLI to print the image
  digest hint if `minimumLauncher` is not met)
- optionally a `tuf/` subdirectory (or `tuf/targets/`) containing current
  Sigstore TUF metadata files (`<N>.root.json`, `timestamp.json`,
  `[<N>.]snapshot.json`, `[<N>.]targets.json`, and
  `[<hex-hash>.]trusted_root.json`; up to 32 files, 4 MiB each, 16 MiB total)
  when Sigstore has rotated keys or the launcher's stored TUF metadata has
  expired.

Then upload and run the upgrade from any signed-in machine:

```sh
varlatch upgrade --remote --from-dir ./varlatch-0.61.0
```

You can also pass `<version>`, `--server <url>`, or `--json` (`--from-dir`
cannot be combined with `--rollback`). The CLI checks `release.json`,
`minimumLauncher`, `SHA256SUMS`, and every file hash locally before uploading.
`varlatchd` stages the uploaded files, the launcher verifies them offline
against its trust state, and the same passkey approval flow (and
`VARLATCH_RELEASES_ACCEPT` for irreversible steps) applies.

### Moving an existing container to managed mode

Follow these steps to switch an existing container installation from `pinned`
to `managed` mode.

**Before you start:**

- Confirm the Docker host runs Linux 6.2 or later with the Landlock LSM enabled
  (ABI 3 or later) and Docker Engine 23.0 or later.
- Confirm your off-host backup destination is configured in a read-only
  `backup_destinations_file` under `/etc/varlatch` (not inside
  `/var/lib/varlatch`) and that both `root-kek` and `backup-key` have Custody
  Attestations.

**Switch to managed mode:**

1. Take a fresh backup and verify it was delivered off-host:

   ```sh
   docker exec <container> varlatchd admin backup run
   ```

2. Deploy a launcher-capable release image (0.60.0 or later) in `pinned` mode
   first, with the separate named runtime volume mounted at
   `/var/lib/varlatch-runtime` (`varlatch-runtime:/var/lib/varlatch-runtime` in
   Compose/Coolify, or `-v varlatch-runtime:/var/lib/varlatch-runtime` in
   `docker run`). Wait for `/readyz` to return `200`, confirm no schema
   migration is pending, and check `launcher status` **while still in `pinned`
   mode**:

   ```sh
   curl -fsS https://vault.example.com/readyz
   docker exec <container> varlatchd admin schema status
   docker exec <container> launcher status
   ```

   Before continuing, verify in `launcher status` that `sandbox:` reports
   `active (Landlock ABI <n>, required: false)` with `<n>` of 3 or higher, and
   `runtime:` reports `mounted, separate, writable, executable`. Adoption never
   runs a schema migration and refuses if `admin schema status` says one is
   needed.
3. On the Docker host (as `root`), add `releases = managed` to
   `/srv/varlatch/varlatchd.conf` (keeping ownership `root:65532` and mode
   `0640`):

   ```ini
   releases = managed
   ```

4. Set `VARLATCH_RELEASES_ADOPT=seed` in your Coolify environment fields,
   Compose variables, or `docker run -e`, then **recreate** the container
   (Coolify: **Redeploy**; Compose: `docker compose up -d --force-recreate`).
   The launcher verifies the seed, checks under Landlock that it opens the
   database as it is, copies the seed into `/var/lib/varlatch-runtime/releases/`,
   writes `record.json`, and starts `varlatchd`.

   Note that adoption writes `record.json` before the supervised `varlatchd`
   child finishes proving its sandbox and private channel (for `ADOPT=seed`,
   `admin schema status` checks Landlock first, while the child's channel and
   sandbox come after; for `ADOPT=new`, both come after). A `record.json` can
   therefore exist on `/var/lib/varlatch-runtime` even after a start that never
   became healthy. Once a record is present, **even `pinned` mode** requires
   Landlock ABI 3 or later, the runtime volume gates, a verifying recorded
   release, the private channel, and an image seed matching recorded `current`
   in version and binary hashes. Switching back to `releases = pinned` alone
   therefore does not recover a failed adoption: to recover, recreate the
   container in `pinned` mode **without** `/var/lib/varlatch-runtime` mounted
   (pinned with no record), which drops the runtime volume's floor and release
   history.
5. Confirm the installation is healthy, then **remove `VARLATCH_RELEASES_ADOPT`**
   from the container environment and **recreate** the container once more
   (Coolify: **Redeploy**; Compose: `docker compose up -d --force-recreate`; a
   plain `docker restart` does not clear the environment variable) so no
   stale-variable warning remains.

**Verify managed mode:**

```sh
curl -fsS https://vault.example.com/readyz
docker exec <container> launcher status
docker exec <container> varlatchd admin doctor
```

Check that:

- `launcher status` reports `managed`, `state:     serving (healthy: true)`,
  `sandbox:   active (Landlock ABI <n>, required: true)` with `<n>` of 3 or
  higher, `runtime:   mounted, separate, writable, executable`,
  `record:    current=<version> previous=none floor=<floor>`, and no warnings.
- `varlatchd admin doctor` passes `launcher.mode`, `launcher.version`,
  `launcher.sandbox`, `launcher.runtime`, `launcher.releases`,
  `launcher.operation`, and `launcher.trust`.
- In the dashboard, **Installation settings -> Release** shows
  `Container, managed by the launcher.` and the `launcher` pre-flight check
  passes.

**Going back to `pinned` mode:**

1. Change `releases = managed` to `releases = pinned` in `varlatchd.conf`, or
   **delete the `releases` line**. If you plan to run an image older than
   `0.60.0`, you **must delete the `releases` line**: images before `0.60.0`
   reject any `releases` line (including `releases = pinned`) and exit with
   status `78` (`unknown setting`). `releases = pinned` and deleting the line
   are equivalent only on `0.60.0` and later.
2. Recreate the container with the image whose seed matches the recorded
   `current` version (pin its verified digest from `varlatchd-image.txt`).
   While `/var/lib/varlatch-runtime` stays mounted with `record.json`, `pinned`
   mode requires Landlock ABI 3 or later, the runtime volume gates, a verifying
   recorded release, the private channel, and a seed matching recorded `current`
   in version and binary hashes.
3. To return to upgrading future releases by digest in `pinned` mode (or to
   recover from a failed adoption), stop the container and recreate it
   **without** `/var/lib/varlatch-runtime` mounted (pinned with no record).
   Unmounting or removing the runtime volume discards its recorded `floor` and
   release history.

## The CLI on other machines

Each person updates their own CLI: `varlatch self-update`, or their package
manager ([Install the CLI](../reference/install-the-cli.md)).
