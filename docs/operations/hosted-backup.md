# Hosted backup: setup, checks and recovery

> Varlatch Cloud, our hosted off-site backup, is coming soon. [Hear when it opens](https://varlatch.com/cloud).

The hosted backup service keeps encrypted copies of this installation's
archives off the host. `varlatchd` delivers each
archive itself; the service sees ciphertext, a size and two checksums, never
a key. This page covers the operator's side: setting it up, checking a
hosted copy, what `doctor` and `backup status` report, and restoring on a
bare machine.

Pairing and unpairing are in [Installation backup and recovery](backup.md#pairing-and-unpairing-a-hosted-destination).
To also send changes as they happen, between full backups, see
[Replication](replication.md).

## Credentials, and where each one lives

| Credential | What it can do | Where it lives |
| --- | --- | --- |
| Pairing Code (`vlbp_…`), or the code from **Add a server** (`vlcc_…`) | pair this host once | typed or read from a file at pairing, never kept |
| Delivery Credential (`vlbd_…`) | announce and deliver archives; it cannot list, read or delete | the credential file beside the destinations file (root:varlatch `0640`) |
| Download Token (`vlbt_…`) | list and download this installation's archives, for about an hour | issued in the portal; given in a file for one command, never kept |
| Archive Read Key | list, read and read the retention of this installation's archives | off the host; given in a file for one command, never kept |

No credential that can read archives is ever stored on the host. A command
that needs one reads it from the file you name, uses it for that one call and
forgets it: it is not written to a record, a log, an error or the audit.
`sudo varlatch admin ...` opens the file as root before it continues as
`varlatchd`'s user, so the file can stay root's alone (`0600`). It must be a
regular file (a symbolic link to one is followed); a FIFO or a device is
refused. `-` reads it from standard input instead.

Two operations need a read credential on a hosted-only installation, and
both check an actual retrieval rather than trusting the service's receipt:

- [the web upgrade](#the-web-upgrade-on-a-hosted-only-installation), where
  an Installation Admin pastes one in the dashboard for that one upgrade;
- [`varlatch migrate --finish --delete-old-data`](migrate-to-0.50.md#finish)
  after a rollback, with `--download-token-file` or `--read-key-file`.

## Connect with one code

Varlatch Cloud is coming soon. [Hear when it opens](https://varlatch.com/cloud).
Until then there is no code to use: the setup wizard marks the hosted choices
as coming soon, and `connect` says Varlatch Cloud isn't open yet when it
cannot reach it.

Once it is open, **Add a server** in the portal gives you a code (`vlcc_…`).
One command then connects backups, replication and
[offline monitoring](watcher.md), and makes a first backup:

```sh
sudo varlatch admin cloud connect
```

In a [managed container](#set-up-in-a-container):

```sh
docker exec -it <container> varlatchd admin cloud connect
```

It asks for the code without showing it. A script can give the code on
standard input instead, never as an argument. `varlatchd` must be running and
have a backup key; it is not restarted.

The command ends with what is on, and what is not and why. If anything is
not, it exits with an error and leaves the rest connected. Run it again with
the same code to finish. If the server is already connected, it asks before it
connects it again, and refuses without a terminal.

## Set up with `varlatch setup`

```sh
sudo varlatch setup --backups hosted --pairing-code-file /root/pairing-code
sudo varlatch setup --backups bucket,hosted --backup-destinations-file /etc/varlatch/backup-destinations.json --pairing-code-file /root/pairing-code
```

- `--backups hosted` delivers to the hosted service only: `pair` names the
  hosted destination in `varlatchd.conf`.
- `--backups bucket,hosted` keeps your bucket as `backup_destination` and adds
  the hosted destination beside it (`"additional": true`). A run's exit
  status follows the bucket; the hosted delivery is reported beside it.
- The code is the one from **Add a server**, which also turns on replication
  and offline monitoring, or a Pairing Code, for backups only.
- On a terminal, setup asks for it without showing it. Without
  one, give `--pairing-code-file`; setup refuses to start without it. The
  journal keeps the file's path, never the code. Delete the file afterwards.
- `--hosted-endpoint` and `--archive-store <origin>,<region>,<bucket>` are for
  a service other than the default one (the default one's archive store is built in).
  Setup takes only a Pairing Code for another service. For a code from **Add a
  server** there, run `varlatch admin cloud connect` after setup with
  `--endpoint` and `--watcher-endpoint`.

Setup pairs once `varlatchd` is running, then makes the first backup. The
first backup counts as delivered when the service confirms it. A delivery
still pending or queued when setup's wait ends is reported, not a failure:
`varlatchd` follows it up on its own (`varlatch admin backup status`). One
the service refused the Delivery Credential for is a failure: `varlatchd`
does not follow it up until you pair again (`sudo varlatch admin backup pair
--name <name>` with a new Pairing Code), then run setup again.

## Set up in a container

This needs a container in [managed mode](upgrade.md#upgrading-a-container-managed-mode)
(`releases = managed` and the `varlatch-runtime` volume). Run the commands as
the container's own user (no `--user`), with the Pairing Code in a file only
you can read:

```sh
docker exec -i <container> varlatchd admin backup pair < pairing-code
docker exec <container> varlatchd admin backup run
docker exec <container> varlatchd admin backup status
```

To stop, `docker exec <container> varlatchd admin backup unpair`. Where a
message or this page says `sudo varlatch admin ...`, run
`docker exec <container> varlatchd admin ...`.

For replication:

```sh
docker exec <container> varlatchd admin replication enable
```

Your `/etc/varlatch` and `/keys` mounts stay read-only: pairing does not
write there.

- **Where the files are.** The credentials, the pairing records and the
  settings pairing makes (`cloud.conf`) are in
  `/var/lib/varlatch-runtime/cloud`, readable by the container's user only.
  They stay through a restart, a redeploy, a managed upgrade and a rollback.
  The running `varlatchd` may read that directory but not change it; only a
  command you run with `docker exec` can. No backup holds these files and no
  restore brings them back.
- **If the `varlatch-runtime` volume is lost or replaced, pair again.**
  Deliveries stop until you do.
- **`varlatchd.conf` wins.** When it sets `backup_destinations_file` or
  `backup_destination`, the ones in `cloud.conf` are not used. A bucket named
  there stays your `backup_destination`, its file is left as it is, and
  pairing adds the hosted destination beside it. Where they select anything
  else, pairing is refused before the code is used: remove them first.
- **If the files cannot be used** (a wrong mode, a damaged `cloud.conf`),
  `varlatchd` starts without them and says so in its log, `backup status` and
  doctor. Backups stay on this host and managed upgrades are refused until it
  is repaired. Run `docker exec -i <container> varlatchd admin backup pair`:
  it sets the modes again before it reads a Pairing Code. Give it a new code,
  or end it there and restart the container to keep the pairing.
- **A rollback to a release older than this feature** does not know these
  files: it delivers nothing until you upgrade again. Nothing is lost.
- **A managed upgrade does not count the hosted copy.** This server may
  deliver copies but not read them, so the upgrade cannot check that one
  arrived and can be restored. With the hosted destination alone, confirm
  [upgrading without an off-site copy](upgrade.md#upgrading-without-an-off-site-copy).
  With a bucket beside it, the bucket's copy is checked as usual.

## Check a hosted copy: `--verify-remote` and `verify-remote`

The Delivery Credential cannot read, so a check of a hosted copy needs a
Download Token or the Archive Read Key, given for that one command:

```sh
# make an archive, deliver it, and check its hosted copy
sudo varlatch admin backup run --json --verify-remote --download-token-file /root/token
# check an archive delivered earlier
sudo varlatch admin backup verify-remote --archive <id> --download-token-file /root/token
sudo varlatch admin backup verify-remote --archive <id> --destination hosted --read-key-file /root/read-key.json
```

What is checked:

- **Exactly the confirmed copy.** The version downloaded must be the one the
  service confirmed for that archive, with the size and SHA-256 this host
  recorded. A Download Token's download answer, or the Archive Read Key's one
  locked version, that names anything else fails the check as the service
  disagreeing with what it confirmed. The storage must serve that version
  too: the download link must name it, and the storage's answer must name it
  in its version header (an answer that names none is refused), so a copy
  with the same bytes under another version never passes for it.
- **Then the same check as a bucket copy's:** it opens, it is that archive,
  this release restores it, the Root KEK opens its canaries, and a restore's
  own writes succeed in a throwaway copy.
- **Recorded against that destination, version and SHA-256 only.** It is
  sent in that archive's next Delivery Report. In the hosted-only layout it
  also goes in the status record's `delivery.remoteVerification`.

Which copy `run --json --verify-remote` checks:

| Layout | Without a read credential | With `--download-token-file` or `--read-key-file` |
| --- | --- | --- |
| bucket only | the bucket copy, as before | refused: no hosted destination |
| bucket and hosted | the bucket copy | the bucket copy and the hosted copy |
| hosted only | refused before an archive is made, saying what to give | the hosted copy |

With a read credential, the run delivers with an operator's priority and holds
the archive until the check ends. It has 10 minutes, counted from when the
archive is in place, for the hosted delivery and the service's
confirmation, working only that archive's delivery meanwhile; a bucket
upload before it counts in them. An upload still under way then stops; an
archive not confirmed by then (the daily cap, a pending check, an outage, a
slow transfer) fails the command, naming the archive, its state and why. Nothing is retried for you: run it again later,
or check that archive with `verify-remote` once `backup status` shows it
delivered. The hold ends with the command, also when varlatchd restarts or
the command is killed meanwhile: varlatchd ends a hold whose command is
gone when it starts and at every retention pass, and a later successful
`verify-remote` of that archive ends it at once.

An Archive Read Key is matched before any call: its endpoint, region and
bucket must be the destination's pinned `archiveStore`, its slot and prefix
the destination's, its Installation ID this installation's. A key for
anything else is refused without a network call. A destination without an
`archiveStore` cannot use the key (pair again, with `--archive-store` for a
service other than the default one); a Download Token still works.

A refused Download Token means it expired, was revoked, or is for another
installation: get a new one in the portal. It never means "pair again".

## The web upgrade on a hosted-only installation

This section is for a Linux host. In a managed container, a hosted copy does
not count as the off-site copy: you
[confirm the upgrade without one](upgrade.md#upgrading-without-an-off-site-copy).

[Upgrading from the web app](upgrade.md#upgrading-from-the-web-app) checks the
pre-upgrade archive's off-host copy before anything stops. With a bucket named
as `backup_destination` (alone or beside a hosted destination) that is the
bucket copy, and nothing changes. When the hosted service is the only
destination, the Delivery Credential cannot read the copy, so the dashboard
asks for a read credential for that one upgrade:

1. After the passkey approval, the Installation Admin pastes a **Download
   Token** (recommended: it expires after an hour and can be revoked in the
   portal) or the content of the **Archive Read Key** file (it does not expire,
   and belongs off the host).
2. `varlatchd` checks it before anything is filed, within 20 seconds: it must
   list (a token, at most 3 pages) or hold (the key) the newest archive this
   host saw confirmed by the service. A key for another archive store, slot or
   installation is refused without a call. A token that lists none of this
   host's archives is reported as such: it may be for another installation,
   or the archives there expired or are held.
3. The credential is held in `varlatchd`'s memory only, for that request, and
   for 30 minutes at most. It is never written: not to the request file, a
   record, a log, the audit or the database, and it is never passed to the
   root helper. A restart of `varlatchd` loses it (ask again).
4. The host helper starts the snapshot with the request's ID only. That run,
   inside the running `varlatchd`, takes the credential once (refused, before
   an archive is made, when less than 15 of its 30 minutes are left: ask
   again), checks that the hosted destination is still the one it was checked
   against, delivers the archive, and has 10 minutes from the archive's
   creation for the delivery and the service's confirmation. It then
   downloads that confirmed version with the credential, drops the
   credential, and runs the restore check. It records the result in the
   archive's progress record (source `supplied-credential`, the request's ID,
   the version and SHA-256).
5. Before stopping anything, the helper (root) reads that record itself, from
   a name it derives, without following links and bounded to 16 KiB, and goes
   on only when it is about this request, the archive its run made, that
   archive's confirmed version, the SHA-256 of root's own kept copy, and a
   pass from this run. Anything else ends the upgrade before the stop.

At most one such request is checked at a time, and at most 5 an hour (a
restart clears the count). Each check's outcome is in the audit log as
`installation.upgrade_backup_verified` (its result, the archive and version
IDs, the request and who asked; never the credential). The terminal upgrade
(`sudo varlatch upgrade`) stays available, with its local snapshot.

The request that files the upgrade must come from this installation's origin
(an `Origin` header equal to `public_url`'s) when it carries a read
credential, and on a hosted-only installation. On an installation whose
upgrade checks a bucket copy, a request without one is checked as before (the
dashboard session). When `varlatchd` cannot read the backup destinations to
tell which layout it has, the dashboard says so instead of offering the
upgrade, a request is refused (`read-credential-unknown`), and `varlatchd`'s
log has the error.

### Your reverse proxy

The request that carries the credential passes through your reverse proxy.
For `POST /v1/installation/upgrade-request`, the proxy must neither log
request bodies nor spool them to disk (a proxy that spools a body writes the
credential to disk before `varlatchd` sees it). `varlatchd` itself refuses a
body over 8 KiB on that route before reading it as JSON.

- **Traefik** (Coolify's default): do not add a `buffering` middleware to the
  router that serves Varlatch (it spools bodies over its memory limit to
  disk). Traefik's access log carries no body; keep it that way (no plugin
  that logs bodies).
- **Caddy**: no `request_buffers` in the `reverse_proxy` block, and no module
  that logs request bodies. The default `log` directive logs no body.
- **nginx**: `proxy_request_buffering off;` and `client_body_in_file_only off;`
  for that location, and no `$request_body` in a `log_format`.
- **Coolify**: use the Traefik or Caddy example for the proxy it runs.

What "memory only" does not cover: `varlatchd` takes the credential out of the
request body itself and zeroes its own bytes once they are used, but that is
best effort: copies Go makes while it is used (a token is a string in each
request to the service, the key a string in the storage client) stay in
memory until they are collected. Nor does it cover swap unless it is
encrypted, a kernel crash dump or a virtual machine snapshot, your proxy
(above), and the browser's own memory. The unit
runs with `LimitCORE=0`. `varlatchd` already holds the Root KEK and the BEK in
the same memory, so none of this is a new kind of exposure.

### Download limits

Every download, here and on a bare machine:

- goes only over `https`, to an address the check allows (never through a
  proxy, never after a redirect), with no credential on the storage request;
- checks free space for the expected size before the first byte;
- refuses a `Content-Length` other than the expected size before reading
  the body, stops at the expected size plus one byte, and removes the partial
  file;
- checks the SHA-256 before the file is put in place, and never replaces an
  existing file;
- ends a transfer with no progress for 60 seconds, and any transfer after 10
  minutes plus one second per 256 KiB.

## What `doctor` reports for a hosted destination

| Check | It looks at |
| --- | --- |
| `hosted.credential` | the credential file the entry names: present, a valid credential bound to the entry's endpoint and slot, mode `0640` root:varlatch (or the service user's `0600`). It shows the path, mode and generation, never the credential, its length or a hash of it |
| `hosted.selection` | an interrupted pairing or unpair, a credential file no entry names, a destination with no `archiveStore`, and a running selection that differs from `varlatchd.conf` |
| `hosted.service` | `GET /v1/meta` answers protocol 1 (no credential is sent). Unreachable is advisory: deliveries wait and are retried |
| `hosted.deliveries` | "pair again" (a revoked or refused credential), no plan (`NOT_ENTITLED`), and the newest confirmed delivery against 26 hours by this host's clock. It shows when the credential was last accepted and the last remote check |
| `hosted.pending` | archives queued or under way, held on this host, lost or refused, pending past their retry window, and the rollback warning: an older release does not know archives awaiting hosted delivery and may remove them |
| `hosted.read` | a statement, with no network call: the Delivery Credential cannot read archives, by design |

For a hosted-only installation these replace the bucket key's checks; beside
a bucket they are advisory and the bucket's checks stay. The checks that read
the delivery records ask the running `varlatchd`; without one they are
unknown.

## `backup status`

`varlatch admin backup status` (and the dashboard) adds, when a hosted
destination is selected:

- `destinations`: each destination's name, kind (`s3` or `hosted`), role
  (`named` or `additional`), and for a hosted one its summary;
- per archive, `hosted`: the state, the confirmed version, `retainUntil`,
  `deliveredAt`, this host's time of the confirmation, the last error, and the
  remote check of that version when one was made;
- warnings: "pair again", no plan, pending past the retry window, lost,
  refused or skipped archives, an additional destination behind on the
  newest archive, and a remote check older than 30 days. When the named
  destination is hosted and its confirmed copies were never checked
  remotely, the warning names the hosted command:
  `verify-remote --archive <id>` with `--download-token-file <file>` (a
  Download Token) or `--read-key-file <file>` (the Archive Read Key). A
  hosted destination beside a named bucket is not warned about.

## Restore on a bare machine

You need the endpoint and a read credential: a Download Token from the
portal, or the Archive Read Key. Nothing else
from the old host, and no installation on the new one.

```sh
# with a Download Token
varlatch admin backup list --download-token-file token
varlatch admin backup download --archive <id> --out /root/restore.vltbak --download-token-file token

# with the Archive Read Key
varlatch admin backup list --read-key-file read-key.json
varlatch admin backup download --archive <id> --out /root/restore.vltbak --read-key-file read-key.json

# then, as for any archive
sudo varlatch setup --restore /root/restore.vltbak --root-kek-file <file> --backup-key-file <file>
```

The credential's file is a regular file, as everywhere. To pipe it in (from a
password manager, say), give `-`: the credential is then read from standard
input, once. A path such as `/dev/stdin` or a process substitution
(`<(...)`) names a pipe, not a regular file, and is refused.

```sh
pass show varlatch/download-token | varlatch admin backup list --download-token-file -
```

- **The listing** follows the service's pages until the last (each page is
  bounded by bytes) and fails as a whole if any page breaks the protocol's
  limits: it is never shown shorter than it is.
- **With a Download Token**, the download must agree with the listing's
  version, size and SHA-256, and the download link and the storage's answer
  must name that version.
- **With the Archive Read Key**, the one locked version of the archive is
  taken (none or several is refused, never guessed), and its size comes from
  the store. There is no other record of its bytes on a bare machine: the
  restore's opening of the archive under the backup key is the check. The
  key must be for the service's archive store. For a service other than the
  default one, give its `--endpoint` and pin its store with
  `--archive-store <origin>,<region>,<bucket>`.
- **Addresses.** A bare machine connects to public addresses only, by the
  same address classes as varlatchd's outbound policy. For a lab service on
  a private network, open its prefixes with `--storage-allow <cidr>,...`. As
  in `outbound_allow`, a loopback, link-local or metadata address opens only
  with a prefix inside its own range (`127.0.0.0/8`, not `0.0.0.0/0`), and
  unspecified, multicast and reserved addresses never open.
- The restore prints the archive's authenticated creation time: check it is
  the archive you meant, not an older one.

### On a replacement container host

You need your copies of both keys and a read credential. On the new host:

1. Do [step 1 of the container installation](../self-hosting/docker-and-coolify.md#1-prepare-directories-keys-and-config)
   with your **saved** `root-kek` and `backup-key`, not new ones, and set
   `releases = pinned` in `varlatchd.conf` for now. Pin the image of the
   release you ran, or a newer one.
2. Put the Download Token in a file the container's user can read, and
   restore. The command finds the newest copy, downloads it and restores it:

   ```sh
   install -d -m 700 -o 65532 -g 65532 /srv/varlatch/restore
   install -m 400 -o 65532 -g 65532 token /srv/varlatch/restore/token
   docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
     -v /srv/varlatch/data:/var/lib/varlatch -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/restore:/restore:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro <image> \
     admin backup restore --download-token-file /restore/token
   rm -r /srv/varlatch/restore
   ```

   If the installation was paired with another service than the default one,
   add `--endpoint <original origin>` to that command: the address you gave
   `backup pair`.

   With the Archive Read Key instead, give `--read-key-file /restore/<file>`
   and `--archive-store <origin>,<region>,<bucket>` (and no `--endpoint`). Do
   not mount `varlatch-runtime` for this command.
3. Set `releases = managed` again and start the container with a new, empty
   `varlatch-runtime` volume and `VARLATCH_RELEASES_ADOPT=seed`
   ([step 2](../self-hosting/docker-and-coolify.md#2-start-the-container)).
   The installation starts **held**: revoke what must not come back, then run
   `docker exec <container> varlatchd admin restore resume`.
4. A restore brings no pairing with it: [pair again](#set-up-in-a-container),
   and the [watcher](watcher.md#in-a-container) too.
