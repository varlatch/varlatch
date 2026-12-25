# Installation backup and recovery

An installation backs itself up: `varlatchd` makes an encrypted archive of
its database every day, checks it, and uploads it when you gave it a bucket.
You need no scheduler and no other program. The host commands below need
root on the host; no Varlatch login is needed, and nothing in a tenant can
configure a destination or start a recovery.

## Keys and recovery inputs

To restore, you need all of these:

1. an archive (`<id>.vltbak`);
2. the **backup key** (the Backup Encryption Key), which opens the archive;
3. the **Root KEK** the archive's values depend on;
4. a `varlatchd` of a release that can read the archive: the one that made
   it, or a newer one;
5. **`/etc/varlatch/varlatchd.conf`, and the files it names:** the
   destinations file and the bucket's key, a proxy's certificates, a private
   certificate authority. An archive records the settings, but a restore on
   a fresh host does not apply them. Keep a copy off this host, with the
   backups' other papers, and again after each change.

Setup makes both keys, in `/etc/varlatch/backup-key` and
`/etc/varlatch/root-kek`, readable by root only (or
[encrypted with the server's TPM](../self-hosting/operate.md#encrypting-the-keys-with-the-tpm),
as `backup-key.cred` and `root-kek.cred`), and shows each once for you
to keep elsewhere. Losing either key makes every archive that needs it
useless. Keep old copies for as long as you keep archives that need them
(including earlier Root KEK versions after a
[Root KEK rotation](key-rotation.md#backups-and-keeping-old-keys)).
Never put a key in the backup bucket. Keep the two keys apart from each
other: whoever has the archive and both keys has every value.
[The Root KEK is your responsibility](../self-hosting/operate.md#the-root-kek-is-your-responsibility)
says how to keep the copies.

## Create and verify

```sh
sudo varlatch admin backup run            # make, check and deliver a backup now
sudo varlatch admin backup verify-remote --ask  # check a remote copy with a read key
sudo varlatch admin backup status         # every archive, and the warnings
```

`run` prints the archive's path, what each check found, how long the
database snapshot was held, and the size of the database and of its archive.
Every archive, scheduled or not, is checked before it counts:

- **integrity:** the archive opens with the backup key, whole, and its
  settings and its installation are what a restore reads;
- **compatibility:** this release can restore it;
- **Root KEK match:** the installed Root KEK opens what the archive holds.

A backup pauses nothing: people and applications go on working while it
runs. It takes a consistent snapshot of the database, compresses it, seals
it with the backup key, and puts it in `/var/lib/varlatch/backups` (mode
0600). The archive holds the database and the settings of `varlatchd.conf`,
never a key. It does not run during maintenance, and `backup run` then says
so.

### The schedule

| Setting | Default | |
|---|---|---|
| [`backup_interval`](../self-hosting/configuration.md#backup_interval) | `24h` | how often; `off` turns the schedule off |
| [`backup_keep`](../self-hosting/configuration.md#backup_keep) | `7` | how many archives stay on this host |
| [`backup_destinations_file`](../self-hosting/configuration.md#backup_destinations_file) | none | the buckets archives can go to |
| [`backup_destination`](../self-hosting/configuration.md#backup_destination) | `offsite` | which of them is used |

When no archive could be made, the next try is an hour later. When the
archive was made but its upload failed, it stays on this host, and the next
try is the next scheduled backup: run `backup run` yourself once the bucket
works again. The journal says why.

### Warnings

`backup status`, `varlatch doctor` and the dashboard (**Installation
settings**, for Installation Admins) show the same warnings:

- no archive within 48 hours;
- the newest archive was not delivered to a destination, or did not pass
  its checks;
- no remote copy has been checked yet, a remote copy failed its check, or
  none passed within 30 days;
- a Root KEK version that archives need had no successful check within 30
  days.

### What a capture costs (measured)

The snapshot is taken online, so its cost is processor and disk time, not
downtime. `backup run` prints both for your installation, and `status`
records them with each archive. Both grow with the audit history.

A backup goes slowly on purpose, so that the server goes on serving: a
database of 600 MB takes several minutes. Run while `varlatchd` is stopped,
it does not.

Archives are compressed. How much smaller they are than the database depends
on what it holds: an audit history compresses well, sealed values little.
While it runs, a backup needs free space for a copy of the database and, in
the worst case, two more: it does not start without three times the
database's size. `varlatch doctor` checks for one. Archives kept on this
host come on top. Finished archives are encrypted. A killed run
can leave its working files in `/var/lib/varlatch/backups`; the next run
removes them.

### Deleted Projects and Organizations

Deleting a Project or an Organization erases its values from the live
database, not from archives. An archive taken before the deletion holds the
data until your retention removes it, and restoring that archive restores
the whole installation, deleted data included. When data must be gone from
backups too, let the retention of every destination run its course.

## S3-compatible destinations

Until you give it a bucket, an installation keeps its archives on its own
disk, and loses them with it. New to S3? Start with the
[Backblaze B2 setup guide](backup-b2.md).

### During setup on a new server

Choose **To an off-server bucket** in `sudo varlatch setup`. At the prompt for
an existing destinations file, press Enter to create one. Enter your HTTPS
S3 endpoint (leave it empty for AWS), region and bucket name. Use an upload
key with [write access only](#scoping-destination-credentials-per-provider)
to `production/` in this bucket. Both the key ID and secret are hidden.

Setup uploads a small text marker under `production/bucket-test/`. It contains
no installation data and stays there until the bucket expires it. If the
upload fails, setup explains the failure and asks again. A successful upload
checks write access only. Check retention and recovery separately.

Setup creates the two files shown below as `root:varlatch` with mode `0640`,
selects `offsite` by default, and uses path-style addressing. It refuses to
replace existing files. Once the answers are saved, rerunning setup resumes
without asking for the key or sending another marker.

To use files you prepared yourself, enter the absolute destinations path
instead. Without a terminal, supply it with
`--backups bucket --backup-destinations-file /etc/varlatch/backup-destinations.json --backup-destination offsite`.
Setup uses that file as supplied. Make sure the service can read both files
once setup creates the `varlatch` group.

### On an existing server or for custom settings

1. Write `/etc/varlatch/backup-destinations.json`:

   ```json
   {
     "offsite": {
       "endpoint": "https://s3.example.net",
       "region": "us-east-1",
       "bucket": "varlatch-backups",
       "prefix": "production/",
       "forcePathStyle": true,
       "writeCredentialsFile": "/etc/varlatch/bucket-write.json"
     }
   }
   ```

   For AWS's standard endpoint, leave `endpoint` out. `prefix` defaults to
   `varlatch/`, `forcePathStyle` to `true`.

2. Write the bucket's key in `/etc/varlatch/bucket-write.json`:

   ```json
   { "accessKeyId": "YOUR_KEY_ID", "secretAccessKey": "YOUR_KEY" }
   ```

   `sessionToken` is optional. The service reads this file itself, so its
   group must be able to read it, and nobody else:

   ```sh
   sudo chown root:varlatch /etc/varlatch/bucket-write.json
   sudo chmod 640 /etc/varlatch/bucket-write.json
   ```

   In the container image, make it `0400`, owned by uid `65532`. `sudo
   varlatch doctor` fails (`files.bucket-key`) when the file is open to
   others, writable by its group, or readable by a group other than the
   service's, and each upload logs the same warning. Give the server a key
   that may only write ([below](#scoping-destination-credentials-per-provider)).

3. Add both settings to `/etc/varlatch/varlatchd.conf`, and restart:

   ```ini
   backup_destinations_file = /etc/varlatch/backup-destinations.json
   backup_destination = offsite
   ```

   ```sh
   sudo systemctl restart varlatchd
   ```

4. Test the bucket, then make a backup:

   ```sh
   sudo varlatch admin backup test-bucket
   sudo varlatch admin backup run
   ```

With a write-only key, expect only the delivery check to pass. Keep the
read key off the server and use it for [remote verification](#verify-the-remote-copy-every-30-days).

`test-bucket` uploads a small test archive with none of the installation's
data in it, and reports three things:

| Check | Passes when |
|---|---|
| delivery | the upload worked |
| retention | the uploaded version has a retention, and deleting it was refused |
| recoverability | the uploaded version was downloaded and opened |

It exits 1 unless all three pass. Retention needs a bucket with versioning
and Object Lock, with a default retention: it is what keeps a stolen host
from erasing its own backups. The test archive stays in the bucket for that
retention.

Objects are `<prefix>/<archive id>.vltbak`. A failed upload leaves the
archive on this host. The bucket's own lifecycle decides how long archives
stay there: Varlatch deletes nothing at a destination. Add a rule that
expires incomplete multipart uploads, and never one that could remove the
newest archive. A bucket on the same disk is no second place.

### Verify the remote copy (every 30 days)

Uploading an archive does not prove that the bucket kept it intact and
readable. Check a remote copy at least every 30 days, with a read-only key
you keep off the host (see [Creating a read-only bucket key](#creating-a-read-only-bucket-key)).

On a host install (the `varlatch` and `varlatchd` binaries on the host, the
configuration at `/etc/varlatch/varlatchd.conf`):

```sh
sudo varlatch admin backup verify-remote --ask
```

Add `--config <file>` when the configuration is somewhere else, for example
`sudo varlatch admin backup verify-remote --ask --config /srv/varlatch/varlatchd.conf`.

On an image install (Docker, Compose or Coolify), run it inside the
container, with an interactive terminal:

```sh
sudo docker exec -it <container> varlatchd admin backup verify-remote --ask
```

Inside the container the command finds the container's own configuration;
add `--config <path inside the container>` only when the container uses a
custom path. Do not point a host `varlatch` at a container's configuration
or data directory: the paths, the user and the control socket it names are
the container's, and the host command would act on the host's view of them.
Run the container's own `varlatchd admin` with `docker exec` instead.

By default, `verify-remote` checks the newest archive of the live database
delivered to the configured destination. Pass `--archive <id>` to check a
specific archive, and `--json` for structured output. An archive delivered to
another destination than the configured one is refused before anything is
asked or downloaded, naming both destinations.

**After an upgrade that changes the database schema**, the archives made
before the upgrade hold the older schema. This release does not restore them;
the release that made them does. `verify-remote` downloads such a copy and
checks that it opens, is the archive its status record names, and matches the
Root KEK. If its only issue is the older schema, nothing is recorded for it:

- Without `--archive`, the check moves on to the next delivered archive,
  newest first, and checks the first one this release restores. It downloads
  at most 3 copies. If all it found were of an older schema, it says "No
  delivered archive this release can check yet", names each archive with the
  release and schema that made it, and exits non-zero. The text output names
  the archives it went past; `--json` lists them under `skipped`.
- With `--archive` naming such an archive, it says this release cannot check
  it, names the archive's release and schema, and exits non-zero.

Run the remote check after the next backup: that archive is made by this
release. A copy that does not open, does not match the Root KEK, or whose
manifest disagrees with its status record (archive id, installation,
release, creation time, or key versions) is still recorded as a failed check.
So is a copy of a newer schema this release does not open. A failure
recorded earlier stays visible until a newer remote check passes.

Ways to give the read key for that single check:

- **Interactive prompt (recommended):** with `--ask`, on a terminal,
  `verify-remote` asks for the read key ID and then the secret, with echo off
  for both. Paste them from your password manager. Without `--ask` (and
  without `--read-credentials-file`) it asks only when standard input is a
  terminal and one `HEAD` shows that the destination's own key is
  upload-only. Ctrl-C, a closed terminal, `SIGTERM` or a suspend (Ctrl-Z)
  give the terminal back with echo on; after `fg` the question is asked
  again with echo off.
- **One-time credentials file:** pass `--read-credentials-file <file>`, using
  the same JSON format as `writeCredentialsFile`. The host command opens the
  file as root, refusing non-regular files (such as FIFOs), files readable or
  writable by group or others (require `chmod 0600`), and files larger than
  16 KiB, and reads it only once it runs as the data directory's owner with
  core dumps off, so the file can stay readable by root alone. Remove the
  file once the check ends.
- **Together with a fresh backup:**
  `sudo varlatch admin backup run --json --verify-remote --read-credentials-file <file>`
  (or `varlatchd admin backup run ...` in a container) creates a backup,
  uploads it with the write key, and verifies the uploaded copy with the read
  key.

The host command passes the read key to `varlatchd` over its Unix control
socket for that one call only, and the check sends it only to the
configured destination: a redirect to anywhere else is refused, never
followed. Neither process writes, logs or prints it,
and before either reads or asks for it the process turns off core dumps for
itself (and, on Linux, marks itself not dumpable, which also keeps other
processes of the same user from reading its memory). The key's bytes are
overwritten once the check ends. This is best effort: copies that the Go
runtime and the S3 client library make while they sign requests are not
under Varlatch's control and stay in memory until it is reused. Without a
read key (when the destination's key can also read, or non-interactively
without `--read-credentials-file`), `verify-remote` uses the destination's
configured key.

Before downloading, `varlatchd` checks that the data volume has enough free
space for the downloaded archive, its decrypted copy and its unpacked
database (plus a 64 MiB margin), and refuses before starting a download if
not. The free space it found then is the check's budget: no copy larger than
an archive can be or than half the budget is downloaded, the unpacking stops
before it starts when the archive's own manifest lists more than the volume
holds, and the check stops once what it wrote (the restore's writes it
makes in the unpacked copy included) reaches the budget. A full disk or
an unreadable free space is this host's failure, never the copy's. Its
temporary files are removed however it ends. A check runs for at most 6
hours, and stops when the command that started it is interrupted.

What the check found out about the copy is recorded in the archive's status
record, so `backup status`, the dashboard and `varlatch doctor` report it: a
pass, a copy that failed a check (integrity, compatibility, Root KEK match,
or another archive under its name), or a copy that is not at the
destination (404). A failed check shows as "Remote copy of <id> failed its
remote check". What says nothing about the copy is **not** recorded, and
the command fails with a non-zero exit and the reason: a key the destination
refuses ("the key cannot read the bucket"), a network or destination error,
too little free space, an interrupted check, or a whole copy of an older
database schema. The archive then keeps the result it had (unchecked, if it
was never checked).

While archives of the live database have been delivered to the configured
destination and none of their remote copies was checked, `backup status`
warns and `varlatch doctor` reports an advisory failure (never a mandatory
one) until a remote check passes. A check of an earlier database's archive,
or of a copy at a destination no longer configured, does not clear it.

A bucket behind a private certificate authority needs that authority among
the [certificates the server trusts](../reference/outbound-policy.md#a-private-certificate-authority).

### Scoping destination credentials per provider

A backup needs only to **write** under its prefix: `PutObject`, the
multipart calls (`CreateMultipartUpload`, `UploadPart`,
`CompleteMultipartUpload`), and `AbortMultipartUpload` on failure. Give the
server a key of its own, as narrow as the provider allows, so a compromised
host cannot list, read, or delete existing archives.

Keep a **separate read-only key** off the host (for example in a password
manager) for restores and for periodic remote checks with
`sudo varlatch admin backup verify-remote`. Choose between:

- **A write-only key on the host + an off-host read-only key (recommended).**
  A compromised host cannot read older archives. Run
  `sudo varlatch admin backup verify-remote` every 30 days and enter the
  read-only key when prompted (it is never kept on the host). `test-bucket`
  reports that retention and recoverability could not be checked with the
  write-only key; verify retention in your bucket settings and run a periodic
  [restore rehearsal](#rehearse-a-restore).
- **A key that may also read** (`GetObject`, `GetObjectVersion` and
  `GetObjectRetention`) under the prefix. `test-bucket` and non-interactive
  remote checks then work without a separate key. Archives are encrypted with
  the backup key, so a copy stolen from the bucket opens only with that key.

#### Creating a read-only bucket key

Grant only read permissions scoped to the backup bucket and prefix, never
write or delete:

- **Backblaze B2:** `b2 key create --bucket YOUR-BUCKET --name-prefix production/ varlatch-backup-verify readFiles` (see the [B2 setup guide](backup-b2.md)).
- **AWS S3 and MinIO:** allow only `s3:GetObject`, `s3:GetObjectVersion`, and `s3:GetObjectRetention` on `arn:aws:s3:::YOUR-BUCKET/production/*`.
- **Scaleway Object Storage:** create an IAM application with `ObjectStorageObjectsRead` and scope its bucket policy to `s3:GetObject` on `YOUR-BUCKET/production/*`.

Why write-only: the bucket key sits on the host's disk, and so does the
backup key (`/etc/varlatch/backup-key`, unless it is encrypted with the
server's TPM). Whoever gets a copy of that disk
already has the current data; with a key that may read, they can also
download and open every archive the bucket keeps, older ones included,
which may hold secrets deleted or rotated since. The server stores no
standing credential that reads its own archives. `sudo varlatch doctor`
asks the destination whether the key may read (`backups.bucket-key-read`,
advisory): one `HEAD` of the newest archive delivered there, which
downloads nothing, or, before any, of a name never written. It reports a
key that may read, and never fails because of it.

A write-only key can still **overwrite** an object if it knows the key name.
Random UUID names only help against a key stolen *off* the host: the host
itself knows recent names (the local `backups/` directory). On providers where overwritten versions expire through lifecycle rules
(B2 counts a superseded version as hidden), overwriting is effectively
deletion. The real protection against a hostile host is provider-side
immutability: versioning plus Object Lock, or the provider's equivalent.

**Backblaze B2:** `writeFiles` scoped to the bucket and prefix; the
[B2 setup guide](backup-b2.md) walks through it. `writeFiles` can hide a file
two ways: re-uploading its name (the old version becomes hidden) or
`b2_hide_file`. A lifecycle rule then deletes hidden versions after its
`daysFromHidingToDeleting`. Keep that value long enough to notice and unhide
(for example 30 days, not 1), or enable Object Lock on the bucket.

**AWS S3:** put-only and prefix-scoped are both possible. IAM authorizes all
three multipart calls with `s3:PutObject`; abort needs `s3:AbortMultipartUpload`.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
    "Resource": "arn:aws:s3:::YOUR-BUCKET/production/*"
  }]
}
```

For a key that may also read, add `"s3:GetObject"`,
`"s3:GetObjectVersion"` and `"s3:GetObjectRetention"`. Against overwrites, enable versioning (a write-only key cannot delete old
versions) or Object Lock in compliance mode. Omit `endpoint` in the
destinations file for AWS.

**Cloudflare R2:** no put-only credential exists. The narrowest API token is
*Object Read & Write* on specific buckets, which can also read, list,
overwrite, and delete. (Prefix-scoped temporary credentials exist but expire,
so an unattended job would have to store the parent token.) Protect the prefix
with an
[R2 bucket lock](https://developers.cloudflare.com/r2/buckets/bucket-locks/);
with this key, the lock is the only thing stopping a compromised host from
deleting archives.

**MinIO:** put-only and prefix-scoped, with the AWS policy above:

```sh
mc admin policy create ALIAS varlatch-backup-put backup-put.json
mc admin user add ALIAS varlatch-backup-writer 'LONG-RANDOM-SECRET'
mc admin policy attach ALIAS varlatch-backup-put --user varlatch-backup-writer
```

Versioning plus object locking makes archives immutable. Avoid the built-in `writeonly` policy: it covers all
buckets.

**Scaleway Object Storage:** create an IAM application with the
`ObjectStorageObjectsWrite` permission set (no delete), then narrow it to the
prefix with a bucket policy allowing only `s3:PutObject` on
`YOUR-BUCKET/production/*` for that application. Two caveats:
- `AbortMultipartUpload` belongs to `ObjectStorageObjectsDelete`, so a failed
  upload cannot abort its parts. Varlatch tolerates that, but the lifecycle
  rule for incomplete multipart uploads is then mandatory.
- Once a bucket policy exists, every other principal (including your own
  console access) must be listed in it, and pushing a policy replaces the old
  one.

For a key that may also read, add `ObjectStorageObjectsRead` and
`s3:GetObject`. Object lock in compliance mode (it requires versioning)
prevents overwrites.

### Pairing and unpairing a hosted destination

`sudo varlatchd admin backup pair` and `sudo varlatchd admin backup unpair`
rewrite the destinations file, write the Delivery Credential file beside it
and may change `varlatchd.conf`. They refuse any of those files, or their
directories, when a user other than root (or the user running them) could
write it. They do not guard against root itself:

> Do not let configuration management replace the destinations file,
> `varlatchd.conf` or their directories while pair or unpair runs.

In a managed container, see [Set up in a container](hosted-backup.md#set-up-in-a-container).

Run pair or unpair between configuration-management runs. If one does replace
a file or directory meanwhile, pair or unpair usually notices and stops
before writing that file. Stopping can still leave earlier steps done: once
the Pairing Code is redeemed, the Delivery Credential file and pair's pending
record stay, and running pair again (with the same code) resumes from them.
An unpair that stops leaves its record, and running unpair again resumes it.

Setting a hosted destination up with `varlatch setup`, checking a hosted copy
(`--verify-remote`, `verify-remote`), what `doctor` and `backup status` report
for it, and restoring from it on a bare machine are in
[Hosted backup: setup, checks and recovery](hosted-backup.md).

## Restore on a fresh host or retry an interrupted restore

A restored installation is the one the archive holds: the same people,
passkeys, credentials and audit log, **as they were then**. A credential
you revoked since works again, a person you removed is back, and a value
you rotated is the old one. So restore it closed, put those things right,
and only then open it.

Every restore leaves the installation **held**. `varlatchd` serves it, but
its background work does not run: no sync, webhook, audit export or
organization deletion, and no local archive is removed, until you run `sudo
varlatch admin restore resume`. While it is held, `varlatch upgrade` is
refused. Scheduled backups go on, and go to your bucket.

Held is not closed: **anyone with a session, token or credential in the
archive can still read and write**, and what they ask for is done. You keep
them away yourself: [Keep clients away](#keep-clients-away).

In short:

1. The old installation is off, everywhere.
2. The saved configuration is in place, every way in closed.
3. Restore.
4. The files have their owner back.
5. You put right what changed since the archive, deletions first.
6. Resume; open the ways in again.

Step by step:

1. **Make sure the old installation no longer serves**, anywhere. Two copies
   of one installation must never run at the same time. With public HTTPS,
   point the name at the new host now: the certificate authority checks it
   there.

2. **Put the configuration in place first**, closed. Copy your saved
   `varlatchd.conf` and the files it names to the same paths, then make the
   changes under [Keep clients away](#keep-clients-away) in it:

   ```sh
   sudo install -d -m 750 /etc/varlatch
   sudo install -m 644 varlatchd.conf /etc/varlatch/varlatchd.conf
   sudoedit /etc/varlatch/varlatchd.conf
   ```

   Setup keeps a `varlatchd.conf` it finds. Without one it writes a new one
   from its questions, which is open.

3. **Restore.** Keep the archive and the two keys in files only root can
   read:

   ```sh
   V=0.67.0  # the release that made the archive, or a newer one
   curl -fsSL -o install.sh https://github.com/varlatch/varlatch/releases/download/v$V/install.sh
   sudo sh install.sh --server -- --restore /root/backup.vltbak \
     --root-kek-file /root/root-kek --backup-key-file /root/backup-key
   ```

   Or, when the binaries are already there, `sudo varlatch setup --restore`
   with the same flags. It installs your keys, restores the archive, checks
   that the Root KEK opens it, starts `varlatchd`, makes a backup and runs
   `varlatch doctor`, which says that the installation is held.

   When it asks how people reach Varlatch, answer **my own reverse proxy**,
   whatever you use: `varlatchd.conf` decides that, not the answer. Only for
   an address such as `http://localhost:8686`, answer **this machine only**.
   The address must be the one the
   installation had: its passkeys belong to it. To change it, restore first,
   then [move it](move-installation.md). Setup refuses a host that holds
   other keys. If it stops, run it again.

   On a server with a TPM, setup offers to encrypt the keys for this machine
   (without a terminal: `--key-protection tpm2`). Encrypted keys of the old
   server (`root-kek.cred`, `backup-key.cred`) do not open here: leave them
   behind, and give setup your own plain copies. To keep those off this server's
   disk, put them in a directory only root can read under `/run`.

4. **Give the files their owner back:**

   ```sh
   sudo chown root:varlatch /etc/varlatch/varlatchd.conf
   sudo chmod 640 /etc/varlatch/varlatchd.conf
   ```

   Do the same for the destinations file and the bucket's key file. When
   setup stopped at the first backup because the service could not read
   one of them, run setup again.

5. **Put right what changed since the archive was made.** Sign in
   ([how](#sign-in-while-it-is-closed)). First, an admin of the organization
   cancels any deletion of it that should not happen: while one is open, it
   blocks the changes below. Then revoke the credentials and remove the
   people again, withdraw the invitations, rotate the values, request the
   deletions that should happen, and set freezes and controls as they were.
   An audit export or your own notes say what those were.

6. **Resume, then open it.**

   ```sh
   sudo varlatch admin restore resume
   sudoedit /etc/varlatch/varlatchd.conf   # take the closing changes out
   sudo systemctl restart varlatchd
   sudo varlatch doctor
   ```

   Point the name at the new host if it is not there yet, and open your
   proxy again.

At the resume, what came due meanwhile is done: organization deletions that
are due run, an audit export being drained past its deadline is given up,
and webhooks and Sync Targets go on from where the archive had them, so a
receiver may see an event twice.

`sudo varlatch admin restore status` says whether the installation is held,
and since when. `resume` is recorded in the audit log. It works with
`varlatchd` stopped too.

### Keep clients away

Close every way in before you restore, and open it again after `resume`:

| Way in | To close it | After `resume` |
|---|---|---|
| every host | `listen = 127.0.0.1:8686` in `varlatchd.conf`, whatever else it uses | put your own line back |
| public HTTPS | `listen_https = 127.0.0.1:443` and `listen_http_redirect = :80` in `varlatchd.conf` | put your own two lines back |
| your own proxy | let the proxy listen on `127.0.0.1` only, or accept only your own address | undo it in the proxy |
| the tailnet | put a `#` in front of every `tailnet` line in `varlatchd.conf`, all of them | remove the `#`s ([the node](#the-tailnet-node)) |
| the container image | run it by hand on a network of its own: [Restoring a backup in a container](../self-hosting/docker-and-coolify.md#restoring-a-backup-in-a-container) | remove that container and network, and deploy |

Port 80 stays open with public HTTPS: it answers the certificate authority
and redirects, and serves nothing else. `listen = 127.0.0.1:8686` closes the
plain listener to the network: a proxy on another machine cannot reach it
until you put your own line back.

#### Sign in while it is closed

- **In a browser,** through SSH. Forward port 443 from your computer, and
  add `127.0.0.1 vault.example.com` to your computer's hosts file until you
  are done. Then open the installation's address:

  ```sh
  sudo ssh -L 443:127.0.0.1:443 you@the-host
  ```

  Other administrators do the same, or reach it through a proxy that
  accepts only their addresses. Passkeys, and the approvals that
  [security controls](../reference/security-controls.md) ask for, work at
  the installation's own address only, so this is the way for them.

- **With the CLI,** on the host, as an Installation Admin. This makes a
  credential, which does not expire, and signs in with it without showing
  it:

  ```sh
  sudo varlatchd admin bootstrap-status      # the administrators' ids
  sudo varlatchd admin recover --identity <identity id> --cli-credential |
    grep -o 'vlt_[A-Za-z0-9_-]*' |
    varlatch login --server http://127.0.0.1:8686 --token-stdin
  ```

  Revoke that credential when you are done: in the dashboard, under your
  account, then Sessions. `varlatch logout` alone does not.

#### The tailnet node

The node's state is not in the archive. On a fresh host it joins again when
you take the `#`s away, so it needs a new auth key in
`tailnet_auth_key_file`. Delete the old node in your tailnet first: while
it is there, the new one gets another name, and the listener stays closed.
On the same host the node keeps its state and needs neither.

With public HTTPS, the certificate is not in the archive either: a new host
obtains its own, through port 80.

### Put an archive back on the same host

Every change since the archive is lost, revocations included. First
[close every way in](#keep-clients-away), and copy the archive out of
`backups/`, so that nothing removes it.

```sh
sudo systemctl stop varlatchd
sudo cp /var/lib/varlatch/backups/ARCHIVE-ID.vltbak /root/
sudo varlatch admin backup restore --in /root/ARCHIVE-ID.vltbak
```

Only when it says `Restore completed`:

```sh
sudo systemctl start varlatchd
```

Then do steps 5 and 6 above, and make a fresh backup.

It uses the keys in `/etc/varlatch`; `--backup-key-file` names another
backup key. It reads the archive and the keys as root, and writes the
database as the service's user. It prints the archive's settings, to compare
with `varlatchd.conf`. With `--check` it checks that the archive would
restore and changes nothing; `varlatchd` may run meanwhile.

It refuses while `varlatchd` runs, a wrong key, an archive it cannot read,
and an archive of another installation, and then changes nothing. It refuses
too while an [upgrade or a rollback is not over](upgrade.md#if-an-upgrade-is-interrupted),
which would replace what you restore. Then run `sudo varlatch upgrade`, which
starts `varlatchd` again, so stop it again before you retry; or, to restore
instead of that, move the upgrade's record aside with the command it prints.

A restore that fails or is killed later, while it replaces the database,
leaves the installation closed: it answers `503` until the restore completes.
Stop `varlatchd`, and run the same restore again with the same archive.

### Rehearse a restore

A backup you never restored is a hope. Restore an archive onto a disposable
machine, isolated from the network the real installation reaches, and look
at what you find. Delete that machine and its copies of the keys
afterwards.

<details>
<summary>Legacy: archives from 0.23.x and earlier</summary>

Varlatch 0.50 does not restore an archive made by 0.23.x or earlier. Keep
the old release, its archives and their keys together for as long as you
may need them. [Old archives: the converter](migrate-to-0.50.md#old-archives-the-converter)
turns one into an archive 0.50 restores.

The commands of those releases (`backup create`, `verify` and `restore`
with `--dir`) are in
[their version of this page](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/operations/backup.md):

- <a id="install-the-operator-cli"></a>[Install the operator CLI](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/operations/backup.md#install-the-operator-cli).
  From 0.50, `install.sh --server` installs it.
- <a id="upgrade-gate"></a>[Upgrade gate](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/operations/backup.md#upgrade-gate).
  From 0.50: [Upgrading](upgrade.md).
- <a id="first-upgrade-from-the-published-v070-release"></a>[First upgrade from the published v0.7.0 release](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/operations/backup.md#first-upgrade-from-the-published-v070-release)
- <a id="coolify-and-older-emergency-dumps"></a>[Coolify and older emergency dumps](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/operations/backup.md#coolify-and-older-emergency-dumps)
- <a id="passkeys-that-shared-a-credential-migration-39"></a>[Passkeys that shared a credential (migration 39)](https://github.com/varlatch/varlatch/tree/v0.23.0/docs/operations/backup.md#passkeys-that-shared-a-credential-migration-39)

</details>
