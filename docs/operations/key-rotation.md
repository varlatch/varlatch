# Rotating the Root KEK

Root KEK rotation replaces the installation's Root KEK with a new random key
(version N+1) and rewraps every envelope directly under the Root KEK: every
Organization KEK, JWT signing keys, and draining audit-export credentials. It
never re-encrypts stored values or per-version DEKs. Rotation runs online, is
crash-safe at every step, and can be aborted before the switch.

## What rotation covers, and its limits

At-rest encryption protects against **copies**: disk images, VM snapshots,
provider backups, volume backups, decommissioned disks, loose file modes,
leftover key files, or a key committed or pasted somewhere. It never protects
against **root on the running host**, which can read keys from `varlatchd`'s
memory.

What Root KEK rotation covers depends on what leaked:

- **Only the Root KEK file leaked** (copied, pasted, or left behind on a
  workstation): rotating the Root KEK is enough. After the switch and finish,
  the leaked key opens no database copy taken after the switch.
- **Both the Root KEK and a database copy leaked together** (for example, a full
  server snapshot or disk image): every stored value at that point is already
  exposed and must be rotated at its providers. Because Root KEK rotation keeps
  each Organization's own KEK unchanged and only changes its outer wrapping,
  that attacker already holds the Organization KEKs from the stolen copy and
  could still open later database copies. Cutting off access to future database
  copies in that case requires Organization KEK rotation, which is separate from
  Root KEK rotation.

Root KEK rotation does not change the **Backup Encryption Key** (`backup-key`).
The two keys are independent by design.

## On a systemd host

All rotation commands run as `root` on the host. A complete rotation restarts
`varlatchd` twice for a few seconds each (once to load both keys, once at finish
to unload the retired key).

### 1. Begin and escrow the new key

```sh
sudo varlatchd admin kek rotate begin
```

`begin` generates version N+1 from the OS CSPRNG, prints it on the terminal
once, and asks you to paste back the copy you saved to confirm off-host escrow.
Only after the paste-back matches does it write `/etc/varlatch/root-kek-next`
(root, `0600`), install the systemd drop-in
`/etc/systemd/system/varlatchd.service.d/rotation.conf`
(`LoadCredential=root-kek-next:/etc/varlatch/root-kek-next`), reload systemd,
and in one database transaction insert the `pending` version row and record a
Custody Attestation for version N+1.

The installation stays `idle` and nothing depends on version N+1 yet: backups
continue normally, and `rotate abort` cleanly removes the pending row and files.

`rotate begin` refuses to start if anything from a prior rotation is in the way:
a stray `root-kek-next` file or rotation drop-in, an unfinished prior rotation
(active key still loaded from `root-kek-next`), an existing `pending` or
`aborting` row, or any non-`idle` rotation state. Run
`sudo varlatchd admin kek rotate status` to see what remains, then clear it
with `rotate abort` (before a switch) or `rotate finish` (after a switch). A
leftover `root-kek.new` or `root-kek.staged.<random>` from an interrupted
`finish` is not in the way on a host: `begin` removes it first, once
`root-kek` is checked to hold the active version (otherwise it refuses, keeps
it, and names it). `begin` refuses when `root-kek` or a leftover is a symlink,
a directory or a FIFO; it never follows a symlink or removes what one points
to.

For non-interactive runs (scripts), write the escrow copy to a new `0600` file
instead of printing it:

```sh
sudo varlatchd admin kek rotate begin \
  --out /root/root-kek-v2.escrow \
  --custody-method copy
```

Move that file to your off-host escrow and remove the local copy. Because
`--out` writes the file locally without verifying your off-host copy,
interactive paste-back safety does not apply. `--custody-method` accepts
`copy`, `passphrase-escrow`, or `shamir-split`.

### 2. Rewrap, verify, and switch

```sh
sudo varlatchd admin kek rotate run
```

`run` restarts `varlatchd` so it loads both version N and version N+1, then:

1. Transitions `installation.key_rotation_state` from `idle` to `rewrapping`
   (recording `installation.kek_rotation_started`). From this moment, new
   Organizations are wrapped under N+1 and new approval and idempotency HMACs
   are keyed under N+1.
2. Rewraps each Organization KEK from N to N+1 in its own write transaction
   (Organizations whose KEK was destroyed also have their version label moved).
   Serving continues normally while Organizations are in a mixed state.
3. Enters `verifying` and checks that every Organization KEK and the N+1 canary
   open under N+1. If any Organization fails, `varlatchd` stays in `verifying`,
   names the failing Organization IDs (never key material), and does not switch.
4. Switches in a single transaction: rewraps `signing_keys` and draining
   `audit_exports` credentials from N to N+1, updates `installation.kek_canary`
   and `installation.root_kek_version` to N+1, marks N `retired` and N+1
   `active` in `root_kek_versions`, returns `key_rotation_state` to `idle`, and
   records `installation.kek_rotated`.

Version N stays loaded in memory as `retired` for HMAC verification only until
`rotate finish`; nothing is wrapped under version N again.

### 3. Take and deliver a backup under the new key

```sh
sudo varlatchd admin backup run
```

`rotate finish` refuses to remove the old key from the host until a verified
backup archive under version N+1 (passing local verification, and remote
verification if recorded) has been delivered to your currently configured
`backup_destination`. An archive delivered to a different destination does not
satisfy the gate. Without an off-host destination configured, `finish` requires
you to type `no off-host backup` interactively (or pass
`--confirm-no-offhost-backup` non-interactively).

### 4. Finish and remove the old key from the host

```sh
sudo varlatchd admin kek rotate finish
```

`finish` removes the old key in crash-safe order:

1. Copies `root-kek-next` to a new file,
   `/etc/varlatch/root-kek.staged.<random>` (created exclusively), with the
   existing `/etc/varlatch/root-kek` file's owner and mode (ACLs, xattrs, and
   SELinux labels are not preserved), fsyncs it, renames it over
   `/etc/varlatch/root-kek`, fsyncs the directory, and reads `root-kek` back
   to check it holds version N+1. A crash between the write and the rename
   leaves the staged copy behind: `rotate status` reports it with the version
   it holds, and `rotate finish` (or `rotate abort`, or a later `rotate
   begin`) removes it, but only once `root-kek` is checked to hold the active
   version. Otherwise the staged copy (or a `root-kek.new` from an earlier
   release's `finish`) may be the one copy that does: they refuse, keep it,
   and name it.
2. Removes `/etc/systemd/system/varlatchd.service.d/rotation.conf` and runs
   `systemctl daemon-reload`.
3. Checks again that `root-kek` holds version N+1 and that `root-kek-next` is
   the file it read, removes `/etc/varlatch/root-kek-next`, and fsyncs the
   directory.
4. Restarts `varlatchd` with version N+1 alone and records
   `installation.kek_retired`.

Every key file step works on `/etc/varlatch` opened once: a key file that is a
symlink, a directory or a FIFO is refused (never followed, never opened
blocking), and nothing is changed. Before it removes anything, `finish` checks
that one of the key files holds the active version N+1, read again at that
moment. If neither `root-kek` nor
`root-kek-next` does (for example, `root-kek-next` was replaced after you
checked it), `finish` refuses and removes nothing: not the drop-in, not
`root-kek-next`. Restore version N+1 from your escrow into `root-kek-next`
as in the recovery steps under
[Aborting before the switch](#aborting-before-the-switch) (from step 2), then
run `finish` again. `abort` refuses the same way before it removes a stray
`root-kek-next`.

If `finish` fails after step 3 (for example, `systemctl restart` fails),
re-running `rotate finish` detects that the running service still holds a
retired key (or is not ready) and restarts it before recording retirement.

Once version N is unloaded, step-up approvals requested before the rotation must
be requested again, and retries reusing an `Idempotency-Key` from before the
rotation are refused with `IDEMPOTENCY_CONFLICT` (failing safe, never applied
twice).

### On a protected installation

When the server keys are encrypted systemd credentials
(`/etc/varlatch/root-kek.cred`), the commands and their order are the same.
The files differ:

- `begin` encrypts the new key in memory, with the protection the installation
  already uses, before it asks for the escrow copy. It writes only the encrypted
  `/etc/varlatch/root-kek-next.cred`, and the drop-in loads that file with
  `LoadCredentialEncrypted=`. If the host cannot encrypt the key, `begin`
  changes nothing.
- `finish` does not copy the file. The name of a credential is sealed into it,
  so `finish` decrypts the new key in memory, encrypts it again as `root-kek`
  and renames that over `root-kek.cred`. The staged copy is encrypted too.
- `begin` refuses `--out` at one of the installation's own key paths. The file
  that `--out` writes is a plain key, as always: move it to your off-host escrow
  and remove the local copy.
- A key file that cannot be decrypted counts as not holding the active version.
  Each command prints the reason, and `finish` and `abort` remove nothing unless
  another file holds the active version.

Elsewhere in this guide, read `root-kek.cred` for `root-kek` and
`root-kek-next.cred` for `root-kek-next`. Where a step puts a plain key into one
of those files, follow
[Putting a key back on a protected installation](#putting-a-key-back-on-a-protected-installation)
instead.

Encrypted keys do not protect against **root on the running host**, and rotating
them does not change that.

### Checking status

```sh
sudo varlatchd admin kek rotate status
```

Shows the active version, rotation state, any background startup resume state
(`Startup resume` or `Startup resume error`), all rows in `root_kek_versions`,
Organizations per version, key files on disk (including a leftover
`root-kek.new` or staged copy from an interrupted `finish`, and the version
each file holds),
which file holds the active version (`Active key in:`, or none of them), and
what remains to be done. It advises removing a leftover copy only while
`root-kek` holds the active version. Works both while `varlatchd` is running
and offline as `root`. Add `--json` for machine-readable output.

## Recovering key files safely

> **Rule:** never shred, remove or overwrite a key file unless a verified
> copy of the key it holds survives elsewhere (in another key file of this
> installation, or in your escrow storage), or it is a working copy you made
> during this procedure from an original that stays in your escrow storage.
> When in doubt, keep the file.

Every recovery step in this guide follows this rule. The checks below are
how you apply it.

### Telling which key a file holds

`varlatchd admin kek verify --file <path>` checks a key file against the
installation's database without printing the key:

- `KEK backup matches this installation.` (exit status 0): the file holds
  the active version.
- `KEK backup matches Root KEK version M (<state>) for this installation.`
  (exit status 0): it holds version M, which is not the active version
  (`<state>` is `pending`, `aborting` or `retired`).
- `KEK verification failed: the key does not match this installation (exit
  status 3).` (exit status 3): it holds a key that opens no Root KEK
  version's canary in the database. That is a key of no version this
  installation knows (for example the key of an aborted rotation), or the
  database's canary is damaged: the check cannot tell which.
- Any other failure (exit status 1, or a Docker error) says nothing about
  the key: the database or the file could not be read, a canary could not
  be read or decoded, or the file holds no plain key (it says `does not
  contain a 32-byte KEK`, for example for a passphrase blob). Fix the cause
  and run the check again.

On a host, run it as `root`. In the image, run it in a one-off container
as in [Offline commands in the image](#offline-commands-in-the-image), with
the directory that holds the file mounted read-only (the examples below
show both).

### Before you write over a key file

`install`, `mv -T`, and the `--out` of `kek restore` and `kek combine` all
replace a file that is already there. Before you write a key to a path,
look at what is there. On a host (here for `/etc/varlatch/root-kek-next`):

```sh
sudo ls -l /etc/varlatch/root-kek-next
sudo varlatchd admin kek verify --file /etc/varlatch/root-kek-next; echo "exit status $?"
```

In the image (here for `/srv/varlatch/keys/root-kek-next`, which the
one-off container sees as `/keys/root-kek-next`):

```sh
sudo ls -l /srv/varlatch/keys/root-kek-next
docker run --rm --user 65532:65532 --network none --read-only \
  -v /srv/varlatch/data:/var/lib/varlatch \
  -v /srv/varlatch/keys:/keys:ro \
  -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
  ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek verify --file /keys/root-kek-next && s=0 || s=$?; echo "exit status $s"
```

- If `ls` reports no such file, there is nothing to lose: write the key.
- If the file already holds the version you are restoring, it is already
  in place: do not write over it.
- Otherwise (it names another version, exits with status 3, or the check
  fails in any other way), never write over it in place. Keep a copy of it
  in a recovery directory first and replace it by rename, as steps 2 to 5
  of the recovery under
  [Aborting before the switch](#aborting-before-the-switch) do (with the
  version you are restoring in place of N, and that version's line from
  `kek verify` wherever a step checks the key: step 3's check of a staged or
  recovered copy and step 4's check of the installed copy. For version N+1
  while it is pending or aborting, that line is `KEK backup matches Root KEK
  version N+1 (...) for this installation.` with exit status 0). After the rename, the copy in the recovery
  directory is the only copy of what the file held: check it before you
  remove the directory (below).

### Before you remove a recovery directory

A recovery directory (`/root/kek-recovery.*`) can hold the only copy of a
key: the copy of a key file that a later step replaced by rename, or an
escrow copy that an earlier release's instructions put there. Before you
remove one, check every file in it. On a host:

```sh
sudo find "$dir" -type f -exec sh -c 'for f; do echo "== $f"; if varlatchd admin kek verify --file "$f" </dev/null; then s=0; else s=$?; fi; echo "exit status $s"; done' sh {} +
```

In the image, give the directory to the image's user so the one-off
container can read it, then check each file:

```sh
sudo chown -R 65532:65532 "$dir"
sudo find "$dir" -type f -printf '%P\n' | while IFS= read -r f; do
  echo "== $f"
  if docker run --rm --user 65532:65532 --network none --read-only \
    -v /srv/varlatch/data:/var/lib/varlatch \
    -v /srv/varlatch/keys:/keys:ro \
    -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
    -v "$dir":/rec:ro \
    ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek verify --file "/rec/$f" </dev/null
  then s=0; else s=$?; fi
  echo "exit status $s"
done
```

Then account for every file:

- `KEK backup matches this installation.`: it holds the active version.
  It is a spare copy once `rotate status` shows `Active key in:` naming
  `root-kek`.
- `KEK backup matches Root KEK version M (...)`: it is a spare copy only if
  your escrow storage holds a verified copy of version M (a plain copy that
  `kek verify --file` named as version M, or a passphrase blob or set of
  shares that `kek restore` or `kek combine` recovered as version M).
  Otherwise move it into your escrow storage.
- Exit status 3: move it into your escrow storage, labelled as a key that
  matched no version of this installation. A positive mismatch cannot tell
  a different key from a damaged canary, so it is never a reason to
  destroy a key.
- `does not contain a 32-byte KEK`: it is not a plain key. It is a spare
  copy only if it is a working copy you brought from your escrow storage
  during this procedure (for example `kek-escrow.json`); move anything else
  into your escrow storage.
- Any other failure: remove nothing, fix the cause, and check again.

To move a file into your escrow storage, copy it there the way you store
escrow copies and confirm the copy, then remove it here with
`sudo shred -u "$dir/<name>"`. Remove the directory only once every file
left in it is a spare copy:

```sh
sudo find "$dir" -type f -exec shred -u {} + && sudo rm -r "$dir"
```

Do this for each recovery directory: `sudo find /root -maxdepth 1 -name
'kek-recovery.*'` lists them.

### Putting a key back on a protected installation

Use this when the installation's keys are encrypted and one of them is lost or
can no longer be decrypted, for example after the TPM was cleared. A plain key
file does not work there. Neither does a credential encrypted under another
name, so each key goes into its own file:

| Key | Name | File in `/etc/varlatch` |
| --- | --- | --- |
| The active Root KEK version, whenever `root-kek.cred` does not open | `root-kek` | `root-kek.cred` |
| The new version of a rotation that has not switched | `root-kek-next` | `root-kek-next.cred` |
| The active version after the switch, before `finish`, while `root-kek.cred` still opens as the previous version | `root-kek-next` | `root-kek-next.cred` |
| The Backup Encryption Key | `backup-key` | `backup-key.cred` |

`sudo varlatchd admin kek rotate status` names the Root KEK file and version to
put back, one at a time: do steps 1 to 6 for that key, then run it again. It
does not check the backup key. A cleared TPM loses that one too, and `varlatchd`
does not start without it. This says whether it still opens, without showing it:

```sh
sudo systemd-creds --name=backup-key decrypt /etc/varlatch/backup-key.cred - >/dev/null && echo "it opens"
```

Follow the [rule for key files](#recovering-key-files-safely).

1. Set the name from the table, and make a private directory in memory, so the
   plain key does not reach the disk:

   ```sh
   name=root-kek
   dir=$(sudo mktemp -d /run/kek-recovery.XXXXXXXXXX) && echo "$dir"
   ```

2. Put the key there as `$dir/key`, from your escrow:
   - Plain copy (always, for the backup key): install a working copy with
     `sudo install -m 600 -o root -g root <copy> "$dir/key"`.
   - Passphrase escrow: `sudo varlatchd admin kek restore --in <blob> --out "$dir/key"`.
   - Shamir shares: `stty -echo; sudo varlatchd admin kek combine --out "$dir/key"; stty echo`,
     with one share per line on stdin, then Ctrl-D.

3. For a Root KEK, check that it is the version you need:

   ```sh
   sudo varlatchd admin kek verify --file "$dir/key"
   ```

   Nothing on the server can check the backup key by itself: step 7 does, with
   an archive.

4. Read the installation's protection from the first line of its drop-in:

   ```sh
   sudo head -n 1 /etc/systemd/system/varlatchd.service.d/key-protection.conf
   ```

   Then encrypt the key. This is the command for `tpm2 pcrs=`. For another mode,
   change `--with-key`. Put any numbers that follow `pcrs=` after
   `--tpm2-pcrs=`. For `host`, leave `--tpm2-pcrs=` out. The output name must
   not exist yet:

   ```sh
   if sudo test -e "/etc/varlatch/$name.cred.restore"; then echo "already exists: stop"; else sudo systemd-creds --name="$name" --with-key=tpm2 --tpm2-pcrs= encrypt "$dir/key" "/etc/varlatch/$name.cred.restore" && sudo chmod 600 "/etc/varlatch/$name.cred.restore"; fi
   ```

5. If `/etc/varlatch/$name.cred` exists, keep a copy of it first:

   ```sh
   keep=$(sudo mktemp -d /root/kek-recovery.XXXXXXXXXX) && echo "$keep"
   sudo cp -p "/etc/varlatch/$name.cred" "$keep/"
   ```

   Then rename the new file into place:

   ```sh
   sudo mv -T "/etc/varlatch/$name.cred.restore" "/etc/varlatch/$name.cred"
   ```

6. Remove the working copy: `sudo rm -r "$dir"`. The original stays in your
   escrow storage.

7. When every key is back, continue as `rotate status` says. Without a rotation,
   start `varlatchd` with `sudo systemctl restart varlatchd`. If you put the
   backup key back, check it with an existing archive:
   `sudo varlatchd admin backup restore --check --opens --in <archive>`.

The copies from step 5 are encrypted, so `kek verify --file` cannot say what
they hold: it reports `does not contain a 32-byte KEK`. Keep them until
`varlatchd` runs and you have confirmed an escrow copy of every key in the
table. Then they can go: they open only on the machine and TPM that made them.

## In the container image (Docker and Coolify)

Inside the single-container image, `/keys` is mounted read-only, so you create
and move the key files on the host and run the `rotate` commands via
`docker exec`. The examples below use `/srv/varlatch/keys` as an example host
directory; replace it with the host directory mounted as `/keys` in your
deployment:

1. Create `root-kek-next` on the host with the same owner and mode as
   `root-kek`, only if no `root-kek-next` is there yet:

   ```sh
   if sudo test -e /srv/varlatch/keys/root-kek-next; then echo "root-kek-next already exists: stop"; else openssl rand -hex 32 | sudo install -m 400 -o 65532 -g 65532 /dev/stdin /srv/varlatch/keys/root-kek-next; fi
   ```

   If it says `root-kek-next already exists`, stop: it may hold the active
   key or an unfinished rotation's key. Never write over it; run `rotate
   status` and follow
   [Recovering key files safely](#recovering-key-files-safely).

2. Make the escrow copy on the host without printing the key (a key printed on
   a terminal stays in its scrollback and in any multiplexer history), move
   that file to your off-host escrow storage, then remove the local copy
   (`root-kek-next` still holds the key):

   ```sh
   if sudo test -e /root/root-kek-vN.escrow; then echo "/root/root-kek-vN.escrow already exists: stop"; else sudo install -m 600 -o root -g root /srv/varlatch/keys/root-kek-next /root/root-kek-vN.escrow; fi
   # copy /root/root-kek-vN.escrow to your off-host escrow storage, then:
   sudo shred -u /root/root-kek-vN.escrow
   ```

   Replace `N` with the new version (the active version plus one; `rotate
   status` shows the active version). If the first command says the file
   already exists, it copied nothing: do not run the other commands. Find
   out what that file holds (see
   [Telling which key a file holds](#telling-which-key-a-file-holds)) and
   keep it unless the [rule](#recovering-key-files-safely) allows removing
   it, then make this copy under another name.

3. Register and attest it (paste back your off-host copy when prompted):

   ```sh
   docker exec -it <container> varlatchd admin kek rotate begin
   ```

   For non-interactive runs, you can pass `--confirm-escrow --custody-method copy`
   instead of interactive paste-back. `--confirm-escrow` skips paste-back
   verification and is weaker than interactive paste-back because it does not
   verify your off-host copy. `--out` does not apply in the image: the key is
   the one you made on the host, its escrow copy is the file from step 2, and
   `begin` refuses `--out`. If a leftover `/keys/root-kek.new` or
   `/keys/root-kek.staged.<random>` from an interrupted step 8 exists,
   `begin` checks that `root-kek` holds the active version (it refuses
   otherwise), keeps the leftover and says so: step 8 removes it.

4. Restart the container (in Coolify: **Restart**; no compose change is needed
   because the whole `/keys` directory is mounted) so `varlatchd` loads both
   `/keys/root-kek` and `/keys/root-kek-next`.
5. Rewrap, verify, and switch:

   ```sh
   docker exec <container> varlatchd admin kek rotate run
   ```

6. Take and deliver a backup under the new key:

   ```sh
   docker exec <container> varlatchd admin backup run
   ```

7. Check readiness to finish and print the command that changes the key
   files:

   ```sh
   docker exec <container> varlatchd admin kek rotate finish
   ```

   If no off-host backup destination is configured, pass `-it` for the
   interactive confirmation prompt (`docker exec -it <container> varlatchd admin
   kek rotate finish`) or pass `--confirm-no-offhost-backup`.

8. `/keys` is read-only in the container, so the key files are changed by
   `varlatchd admin kek promote`, run as one one-off container that mounts
   your host keys directory read-write for this step only (and the data
   directory and the configuration read-only, with no network). Stop the
   container (in Coolify: **Stop**; with Docker: `docker stop <container>`),
   then run the command `finish` printed on the host. With the example paths
   it is:

   ```sh
   docker run --rm --user 65532:65532 --network none --read-only \
     --mount type=bind,source='/srv/varlatch/keys',target=/keys \
     --mount type=bind,source='/srv/varlatch/data',target=/var/lib/varlatch,readonly \
     --mount type=bind,source='/srv/varlatch/varlatchd.conf',target=/etc/varlatch/varlatchd.conf,readonly \
     ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek promote
   ```

   The single-quoted paths are the host paths: use your deployment's, inside
   the quotes (the shell expands nothing there). A host path that contains a
   single quote, a double quote, a comma or a newline is not supported: move or link it to a
   plain path first. Use the image your deployment runs, by digest:
   `docker inspect -f '{{index .RepoDigests 0}}' "$(docker inspect -f
   '{{.Image}}' <container>)"` prints it (if `docker inspect -f
   '{{.Config.Image}}' <container>` already shows an `@sha256:` reference,
   use that). Then start the container again.

   With no off-host backup destination configured, the command `finish`
   prints ends in `admin kek promote --confirm-no-offhost-backup`: `promote`
   checks the backup again exactly as `finish` did (a verified archive under
   version N+1 delivered to your destination, or that confirmation) before
   it replaces `root-kek`, and refuses, changing nothing, without it.

   `promote` runs only in the container image, and only while `varlatchd` is
   stopped: `varlatchd` holds a lock on `varlatchd.lock` in the data
   directory for as long as it runs, and `promote` refuses while that lock is
   held (it holds it itself until it ends, so the container cannot start
   meanwhile). It also refuses while another `promote` holds its lock on the
   keys directory. It changes nothing unless the database is `idle` with no
   rotation in flight. It reads the active version N+1 and its canary from the
   database (opened read-only) and checks every key against it. It refuses,
   changing nothing, when `root-kek`, `root-kek-next`, `root-kek.new` or a
   staged copy is a symlink, a directory or a FIFO (it never follows a
   symlink or opens a file in a way that could block). When `root-kek-next`
   holds version N+1, it writes a copy to a new file
   (`root-kek.staged.<random>`, created exclusively, with `root-kek`'s owner
   and mode), fsyncs it, renames it over `root-kek`, fsyncs the directory,
   and reads `root-kek` back to check it. Only then does it remove leftover
   copies, check `root-kek` again and that `root-kek-next` is still the file
   it read, remove `root-kek-next`, and fsync the directory. If neither
   `root-kek` nor `root-kek-next` holds version N+1, it refuses and changes
   nothing: restore version N+1 from your escrow into `root-kek-next` as in
   the recovery steps under
   [Aborting before the switch](#aborting-before-the-switch) (from step 2,
   with the image paths there), then run it again. If it is interrupted (or
   the host crashes), run it again: it completes the same steps from
   whatever state they reached, and says when there is nothing left to do.

   `finish` checks the key files the same way before it prints anything: if
   neither file holds the active version, it refuses and prints no command;
   if `root-kek` already holds version N+1 and `root-kek-next` is gone, it
   says so and prints no command.

   When the container starts with `/keys/root-kek` alone, `varlatchd` records
   `installation.kek_retired` automatically. If you re-run `rotate finish`
   after updating the host files but before restarting the container, it tells
   you to restart the container so `varlatchd` unloads the retired key.

   A leftover copy from an interrupted run (`/keys/root-kek.staged.<random>`,
   or `/keys/root-kek.new` from an older release) is listed by `rotate
   status` with the version it holds (`varlatchd admin doctor` reports a
   `root-kek.new`). `promote` removes leftovers once `root-kek` holds the
   active version; until then one of them may be the one copy that does, so
   it keeps them, and `rotate status` names the one to keep
   (`Active key in:`).

9. Confirm the rotation is complete:

   ```sh
   docker exec <container> varlatchd admin kek rotate status
   docker exec <container> varlatchd admin doctor
   ```

   `status` shows rotation state `idle` on the new active version, the old
   version `retired`, `root-kek` holding the new version, `root-kek-next`
   absent, no leftover `root-kek.new`, and the next action `idle on version
   N+1; no rotation in progress`. The doctor's `kek.rotation` check passes.

### Offline commands in the image

When the container is stopped, or exits at start (for example with code 78
during a rotation), there is nothing to `docker exec` into. Run the command in
a one-off container instead: the same image (by digest) the deployment runs,
the same user and the same mounts, with no network. Using the example paths
(`/srv/varlatch/data`, `/srv/varlatch/keys` and `/srv/varlatch/varlatchd.conf`;
use your deployment's):

```sh
docker run --rm --user 65532:65532 --network none --read-only \
  -v /srv/varlatch/data:/var/lib/varlatch \
  -v /srv/varlatch/keys:/keys:ro \
  -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
  ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek rotate status
```

The same form runs `admin kek rotate abort` (see
[Aborting before the switch](#aborting-before-the-switch)): run `abort` this
way only while the container is stopped. `admin kek promote` (step 8 above)
is the one command that mounts `/keys` read-write, and it mounts the data
directory read-only. `docker inspect -f '{{index .RepoDigests 0}}'
"$(docker inspect -f '{{.Image}}' <container>)"` shows the digest of the
image the container was created from.

#### Recovering a key from escrow in the image

Follow the rule in
[Recovering key files safely](#recovering-key-files-safely) throughout.
The image has no writable place for a recovered key: its root file system and
`/keys` are read-only. To recover a key from passphrase escrow
(`admin kek restore`) or Shamir shares (`admin kek combine`) on an image-only
install, run the command in a one-off container with the same image digest,
user and mounts as above, plus a private host directory mounted read-write at
`/out` for the output. Make that directory with `mktemp -d` (created
atomically with a unique name, mode `0700`), and give its `out` subdirectory
to the image's user:

```sh
dir=$(sudo mktemp -d /root/kek-recovery.XXXXXXXXXX) && echo "$dir"
sudo install -d -m 700 -o 65532 -g 65532 "$dir/out"
```

Note the path it prints: the commands below use `$dir`, and a new shell does
not have it. `sudo find /root -maxdepth 1 -name 'kek-recovery.*'` lists these
directories if you lose it.

- **Passphrase escrow:** copy the escrow blob into the directory, then run
  `restore`. It prompts for the passphrase, so pass `-i` and `-t`:

  ```sh
  sudo install -m 400 -o 65532 -g 65532 /path/to/kek-escrow.json "$dir/out/kek-escrow.json"
  docker run --rm -i -t --user 65532:65532 --network none --read-only \
    -v /srv/varlatch/data:/var/lib/varlatch \
    -v /srv/varlatch/keys:/keys:ro \
    -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
    -v "$dir/out":/out \
    ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek restore --in /out/kek-escrow.json --out /out/root-kek
  ```

- **Shamir shares:** `combine` reads the shares from stdin, so pass `-i`
  (it shows no prompt, so `-t` is not needed). `stty -echo` stops your
  terminal from showing what you type; type or paste one share per line,
  then press Ctrl-D, and `stty echo` turns it back on (run `stty echo`
  yourself if the command is interrupted):

  ```sh
  stty -echo; docker run --rm -i --user 65532:65532 --network none --read-only \
    -v /srv/varlatch/data:/var/lib/varlatch \
    -v /srv/varlatch/keys:/keys:ro \
    -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
    -v "$dir/out":/out \
    ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek combine --out /out/root-kek; stty echo
  ```

Both check the recovered key against the installation's canary and print
which Root KEK version it is. Check the recovered key itself before you
install it, with `admin kek verify --file /out/root-kek` in the same kind of
one-off container (mount `"$dir/out":/out:ro`; the recovery steps below show
it). Only a positive mismatch says the recovered key is wrong: `kek verify`
exits with status 3 and prints `KEK verification failed: the key does not
match this installation (exit status 3).` when the file holds a key, every
Root KEK version's canary in the database was read and decoded, and the key
fails authentication against all of them. Then remove it with `sudo shred -u "$dir/out/root-kek"` (it is a copy:
the escrow it came from stays). A positive mismatch cannot tell a different
key from a damaged canary in the database, so never destroy an escrow copy
(a plain escrow file, a passphrase blob or a share) because of it. Any other
failure (exit status 1, or a Docker error: the database or the file could
not be read, or the file holds no key) says nothing about the key: keep
every file, fix the cause, and run the check again. If it prints `KEK backup
matches Root KEK version M (...)`, it is another version's key: do not
install it in place of the active key, and keep it (it may be the copy that
an archive made under version M needs). When it passes, install it into your host keys directory with the owner and
mode of `root-kek`, under the name the step you are following asks for (for
the recovery steps below, `/srv/varlatch/keys/root-kek-next.restore`, a
working copy of this procedure; for a name that may already hold a key,
first see [Before you write over a key file](#before-you-write-over-a-key-file)).
The staging name must not exist yet: an earlier recovery may have left a
key there, and it may be the only copy. If `sudo ls -l
/srv/varlatch/keys/root-kek-next.restore` shows a file, move it into this
recovery directory first (`sudo mv -n /srv/varlatch/keys/root-kek-next.restore
"$dir/root-kek-next.restore.earlier"`, then check that `ls` no longer shows
it); the recovery directory's check before removal accounts for it:

```sh
sudo install -m 400 -o 65532 -g 65532 "$dir/out/root-kek" /srv/varlatch/keys/root-kek-next.restore
```

Keep `$dir/out/root-kek` until the installed copy itself passes its check
(for the recovery steps below, step 4's `kek verify --file`): if the install
fails, or the installed copy fails that check although the recovered key
passed, remove only the installed copy and install it again from this copy.
Once the installed copy passes, and you no longer need the directory, check
every file in it as in
[Before you remove a recovery directory](#before-you-remove-a-recovery-directory),
then remove it with the plain key in it:

```sh
sudo find "$dir" -type f -exec shred -u {} + && sudo rm -r "$dir"
```

The server's own messages (for example the reason for an exit 78) are in
`docker logs <container>`, or in Coolify's logs for the application: the image
has no `journalctl -u varlatchd`.

## Aborting before the switch

At any point before the switch completes (`pending`, `rewrapping`, or
`verifying`), you can abandon the rotation:

```sh
sudo varlatchd admin kek rotate abort
```

- If `rotate run` has not started yet (`pending`), `abort` deletes the pending
  row, records `installation.kek_rotation_aborted`, removes the drop-in and
  `root-kek-next`, and restarts `varlatchd` if needed.
- If rewrapping already began, `abort` marks the row `aborting`, switches new
  Organizations and HMACs back to version N, rewraps every moved Organization
  back to version N, deletes the `aborting` row, records
  `installation.kek_rotation_aborted`, removes the drop-in and `root-kek-next`
  (drop-in first), and restarts `varlatchd` with version N alone.
- **In the container image:** `/keys` is mounted read-only inside the
  container, so `abort` updates the database (rewrapping any moved
  Organizations back to version N and deleting the pending or aborting row)
  and prints the host cleanup step without removing `/keys/root-kek-next`.
  - **While `pending`** (before `rotate run`): run it in the running container
    with `docker exec <container> varlatchd admin kek rotate abort`.
  - **In the middle of the rewrap** (`rewrapping` or `verifying`): the
    container must be stopped. `rotate run` runs in the foreground until the
    switch, and a container that starts during a rotation resumes it forward
    on its own, so a running container offers no moment to abort it. Stop the
    container (in Coolify: **Stop**; with Docker: `docker stop <container>`),
    then run `abort` offline in a one-off container with the deployment's
    image, user and mounts (see
    [Offline commands in the image](#offline-commands-in-the-image)) before
    anything starts the container again:

    ```sh
    docker run --rm --user 65532:65532 --network none --read-only \
      -v /srv/varlatch/data:/var/lib/varlatch \
      -v /srv/varlatch/keys:/keys:ro \
      -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
      ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek rotate abort
    ```

  Either way, `abort` then prints the one-off container that removes
  `root-kek-next` (it holds the aborted key) in your host keys directory:
  `admin kek promote --abort`, the command of step 8 of the image steps with
  `--abort` and the fingerprint of the `root-kek-next` that `abort` read.
  Stop the container, run it on the host, then start the container so
  `varlatchd` runs on version N alone:

  ```sh
  docker run --rm --user 65532:65532 --network none --read-only \
    --mount type=bind,source='/srv/varlatch/keys',target=/keys \
    --mount type=bind,source='/srv/varlatch/data',target=/var/lib/varlatch,readonly \
    --mount type=bind,source='/srv/varlatch/varlatchd.conf',target=/etc/varlatch/varlatchd.conf,readonly \
    ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek promote --abort --next-fingerprint <fingerprint>
  ```

  It does what step 8's `promote` does, with one difference: it removes a
  `root-kek-next` that does not hold the active version (without `--abort`,
  `promote` keeps such a file and refuses). It removes only the file `abort`
  read: `<fingerprint>` (printed by `abort`; `none` when it found no
  `root-kek-next`) is a digest of that file salted with the installation ID,
  and `promote --abort` refuses, removing nothing, when `root-kek-next` is
  any other file. So a saved command run again later, after you made a
  fresh key in `root-kek-next` for the next rotation, keeps that key; run
  again once `root-kek-next` is gone and `root-kek` holds version N, it says
  the cleanup is already done and exits 0. It also checks first that the database has no rotation in flight and that
  `root-kek` holds version N (read now), and refuses when `root-kek` holds a
  retired version (the rotation switched: run `finish` instead). If `root-kek-next` is
  already gone, `abort` says so and prints no command. If neither `root-kek`
  nor `root-kek-next` holds version N, `abort` prints no command and says so;
  recover version N from your escrow with the recovery steps below.

  An aborted key is never registered again: a later `rotate begin` refuses a
  `/keys/root-kek-next` last changed before the abort and asks for a freshly
  made key (step 1 of the image steps above). That check looks only at the
  file's modification time, so a copy of the aborted key put back later (for
  example restored from escrow or a backup) gets a fresh time and passes it.
  Do not reuse an aborted key: for the next rotation, always generate a new
  one, and destroy the escrowed copies of the aborted key.
- **If the key files were swapped by hand** while a rotation is `pending` or
  `aborting` (`root-kek-next` holds the active version N and `root-kek` does
  not), `abort` still aborts: on a host it copies version N from
  `root-kek-next` back over `root-kek` before removing `root-kek-next`; in the
  image it prints the `admin kek promote --abort` one-off container, which
  does the same. Either way, it copies only a `root-kek-next` that still
  opens the active version when the copy is made. This is why you never
  remove `root-kek-next` by hand after an abort: here it holds the only
  copy of the active key on the host. In the image, run exactly the
  command `abort` prints; if `abort` prints no command, or `promote
  --abort` refuses, remove nothing and run `rotate status`.
- **If that abort is interrupted** on a host after its database step and
  before the copy back (a crash, or the copy failing), the installation is
  `idle` on version N, `root-kek` still holds the aborted version N+1 and
  `root-kek-next` holds version N. `abort` then refuses, saying the rotation
  has already switched to version N. Run `sudo varlatchd admin kek rotate
  finish`: it copies version N from `root-kek-next` over `root-kek` and removes
  `root-kek-next`. Its backup check is the usual one, for version N: a
  retained, verified archive under version N delivered to your destination
  (a recent one made before the rotation began usually is); if there is none,
  run `sudo varlatchd admin backup run` first.

  Just before the copy back, `abort` checks once more that `root-kek-next`
  still opens the active version N. If that check refuses (`root-kek-next`
  changed after `abort` read it, and `abort` reports that `root-kek` was not
  replaced), the database abort has already happened: the installation is
  `idle` on version N, `root-kek` still holds the aborted version N+1, and
  `root-kek-next` no longer holds version N. Running `abort` again does not
  help. Recover version N from your escrow instead. Do not move or delete
  `root-kek-next` while you do: the rotation drop-in still names it, so if
  `varlatchd` restarts in the meantime systemd fails it with
  `243/CREDENTIALS`. Replace it in one rename instead, following the
  [rule for key files](#recovering-key-files-safely):

  1. Confirm the state: `sudo varlatchd admin kek rotate status` shows
     `Rotation state: idle` on version N and no `In-flight version` line.
  2. Keep a copy of the changed file, so nothing is lost while you recover.
     Make a private directory for this recovery with `mktemp -d` (created
     atomically with a unique name, mode `0700`), then copy the file into it
     (do not move it):

     ```sh
     dir=$(sudo mktemp -d /root/kek-recovery.XXXXXXXXXX) && echo "$dir"
     sudo install -m 600 -o root -g root /etc/varlatch/root-kek-next "$dir/root-kek-next.changed"
     ```

     Note the path it prints: the later steps use `$dir`, and a new shell
     does not have it (set `dir=` to the noted path again). If you lose it,
     `sudo find /root -maxdepth 1 -name 'kek-recovery.*'` lists the recovery
     directories. If you start these steps again, step 2 makes a new
     directory each time: note each path, and keep the earlier ones until
     step 8 removes them.

  3. Stage version N from escrow in a new file next to `root-kek-next`,
     `/etc/varlatch/root-kek-next.restore`, with the same mode and owner
     (`0600`, `root:root`). That name must not exist yet: an earlier
     recovery may have left a key there, and it may be the only copy. If
     `sudo ls -l /etc/varlatch/root-kek-next.restore` shows a file, move it
     into this recovery directory first, then check that `ls` no longer
     shows it (step 8 checks it before anything is removed):

     ```sh
     sudo mv -n /etc/varlatch/root-kek-next.restore "$dir/root-kek-next.restore.earlier"
     ```

     Then stage it using your escrow method:
     - Plain copy: copy your escrowed 64-hex key into the recovery
       directory as `$dir/root-kek-vN.escrow` (mode `0600`). It is a working
       copy: never move the original, and keep it in your escrow storage,
       outside every recovery directory (step 8 destroys what they hold).
       Then
       `sudo install -m 600 -o root -g root "$dir/root-kek-vN.escrow" /etc/varlatch/root-kek-next.restore`.
     - Passphrase escrow: `sudo varlatchd admin kek restore --in <blob> --out
       /etc/varlatch/root-kek-next.restore`.
     - Shamir shares: run the command below, then type or paste one share
       per line and press Ctrl-D. `stty -echo` stops your terminal from
       showing the shares and `stty echo` turns it back on (run `stty echo`
       yourself if the command is interrupted). Never pass shares as
       `--share` arguments here: arguments stay in your shell history and in
       the sudo log.

       ```sh
       stty -echo; sudo varlatchd admin kek combine --out /etc/varlatch/root-kek-next.restore; stty echo
       ```
  4. Check that the staged file holds the active version N, not an older
     version from an earlier escrow (`restore` and `combine` write an older
     version with only a warning):

     ```sh
     sudo varlatchd admin kek verify --file /etc/varlatch/root-kek-next.restore
     ```

     It must print `KEK backup matches this installation.` If it fails with
     any status other than 3 (the database or the file could not be read, a
     canary could not be decoded, or the file holds no key), the check said
     nothing about the key: keep
     every file, fix the cause, and run it again. If it names another Root
     KEK version, or exits with status 3 and prints `KEK verification
     failed: the key does not match this installation (exit status 3).`,
     the staged file is not version N: remove it, then find out whether the
     copy or its source is wrong before you remove anything else:

     ```sh
     sudo shred -u /etc/varlatch/root-kek-next.restore
     ```

     - Plain copy: check the source itself with
       `sudo varlatchd admin kek verify --file "$dir/root-kek-vN.escrow"`.
       If it prints `KEK backup matches this installation.`, the source is
       version N and only the copy failed (for example the install was
       interrupted, or the disk was full): keep the source, fix the cause,
       and stage it again (step 3). If the source itself is a positive
       mismatch (exit status 3 with the line above), do not use it: note in
       your escrow records that this escrow copy did not match, keep the
       original in escrow, and bring another escrow copy for version N. A
       positive mismatch cannot tell a different key from a damaged canary
       in the database, so it is never a reason to destroy an original
       escrow copy. If it names another Root KEK version, keep the original
       in escrow (it is that version's key) and bring another escrow copy
       for version N. On any other failure keep it, fix the cause, and check
       it again.
     - Passphrase escrow or Shamir shares: `restore` and `combine` write
       the recovered key straight to the staged file, so a positive
       mismatch, or a match with another version, means that escrow holds
       another version: use another escrow (blob or set of shares) for
       version N.

     Never remove the source you staged from until the staged file itself
     passes this check.
  5. Check that `root-kek-next` is still the file you copied in step 2, then
     rename the staged file over it (one rename in the same directory, so
     `root-kek-next` is never missing) and confirm the result:

     ```sh
     sudo cmp /etc/varlatch/root-kek-next "$dir/root-kek-next.changed" && sudo mv -T /etc/varlatch/root-kek-next.restore /etc/varlatch/root-kek-next
     sudo varlatchd admin kek rotate status
     ```

     If `cmp` reports a difference (or a missing file), `root-kek-next`
     changed again after step 2: nothing was renamed. Copy it again as in
     step 2 (into the same `$dir`, under a new name such as
     `root-kek-next.changed2`), then repeat this step comparing against that
     copy. Once the rename is done, `$dir/root-kek-next.changed` is the only
     copy of the key that `root-kek-next` held: step 8 checks it before
     anything removes it.

     `status` must still show `Rotation state: idle` on version N with no
     `In-flight version` line, and `root-kek-next` with `version=N`. Do not
     run `finish` until it does: `finish` copies `root-kek-next` over
     `root-kek` only when `root-kek-next` opens the active version, and when
     neither file holds it, `finish` refuses and removes nothing.
  6. If `finish`'s backup check needs an archive under version N (see above),
     take it now with `sudo varlatchd admin backup run`, after version N is back in
     `root-kek-next`, so the `varlatchd` that makes it can load version N.
  7. Run `sudo varlatchd admin kek rotate finish`. As above, it copies version
     N from `root-kek-next` over `root-kek` and removes `root-kek-next` and
     the drop-in. It restarts `varlatchd` only if the unit is active; if it
     was down, start it: `sudo systemctl start varlatchd`.
  8. Once `systemctl status varlatchd` shows it running and `rotate status`
     shows `root-kek` holding version N with `root-kek-next` absent, check
     every file in the recovery directory before you remove it, as in
     [Before you remove a recovery directory](#before-you-remove-a-recovery-directory).
     Your copy of the changed file is now the only copy of the key that
     `root-kek-next` held: unless the check shows it holds version N (now in
     `root-kek`) or a version with a verified copy in your escrow storage,
     move it into your escrow storage first. The copy of your escrow from
     step 3 (for a plain copy) is a working copy: its original stays in
     your escrow storage. Then remove the directory:

     ```sh
     sudo find "$dir" -type f -exec shred -u {} + && sudo rm -r "$dir"
     ```

     If you started these steps more than once, check and remove each
     earlier directory the same way (set `dir=` to each path you noted;
     `sudo find /root -maxdepth 1 -name 'kek-recovery.*'` lists them): an
     earlier directory can hold an escrow copy that older instructions put
     there. If `rotate status` does not show `root-kek` holding version N
     with `root-kek-next` absent, do not remove anything: the directory
     holds your copy of the changed file. Run `sudo varlatchd admin kek
     rotate status` again and act on what it says, or start again from
     step 1.

  **In the container image** the same state arises if `root-kek-next` changes
  on the host after `abort` reads it: `abort` does not copy there, it prints
  the `admin kek promote --abort` one-off container, which copies
  `root-kek-next` over `root-kek` only if `root-kek-next` holds version N when
  it runs; otherwise it refuses and changes nothing. If it refuses (or
  `rotate status`, through `docker exec` or the one-off form in
  [Offline commands in the image](#offline-commands-in-the-image) when the
  container is stopped, does not show `root-kek-next` with `version=N`),
  recover on the host, in your host keys directory (for example
  `/srv/varlatch/keys`), with the steps above and these host paths, owner and
  mode:

  - Step 2: `sudo install -m 600 -o root -g root /srv/varlatch/keys/root-kek-next "$dir/root-kek-next.changed"`
    (after the same `dir=$(sudo mktemp -d ...)`).
  - Step 3: as on a host, the staging name
    `/srv/varlatch/keys/root-kek-next.restore` must not exist yet: if
    `sudo ls -l` shows it, move it into the recovery directory first
    (`sudo mv -n /srv/varlatch/keys/root-kek-next.restore "$dir/root-kek-next.restore.earlier"`,
    then check that `ls` no longer shows it). Put the key to stage in
    `$dir/out/root-kek` first, and check it
    there before you install it. For a plain copy:
    `sudo install -d -m 700 -o 65532 -g 65532 "$dir/out"` and
    `sudo install -m 400 -o 65532 -g 65532 "$dir/root-kek-vN.escrow" "$dir/out/root-kek"`
    (`$dir/root-kek-vN.escrow` is a working copy, as in step 3 above: keep
    the original in your escrow storage, outside every recovery directory).
    For passphrase escrow or Shamir shares, recover the key in a one-off
    container into `$dir/out/root-kek`, as in
    [Recovering a key from escrow in the image](#recovering-a-key-from-escrow-in-the-image)
    (use the same `$dir`; skip its `mktemp -d` line). Check the source:

    ```sh
    docker run --rm --user 65532:65532 --network none --read-only \
      -v /srv/varlatch/data:/var/lib/varlatch \
      -v /srv/varlatch/keys:/keys:ro \
      -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
      -v "$dir/out":/out:ro \
      ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek verify --file /out/root-kek
    ```

    It prints `KEK backup matches this installation.` when the source is
    version N. Only a positive mismatch says the source is wrong: the
    command exits with status 3 and prints `KEK verification failed: the
    key does not match this installation (exit status 3).` Then remove the
    checked copy with `sudo shred -u "$dir/out/root-kek"` and use another
    escrow copy. For a plain copy, keep `$dir/root-kek-vN.escrow` and the
    escrow it came from: only the staged copy was checked. If it names
    another Root KEK version, do not install it and keep both files (they
    are that version's key); use another escrow copy for version N. On any
    other failure (exit status 1, or a Docker error: the database or the
    file could not be read) remove nothing: fix the cause and run the check
    again. When it matches,
    install it with the owner and mode of `root-kek`:
    `sudo install -m 400 -o 65532 -g 65532 "$dir/out/root-kek" /srv/varlatch/keys/root-kek-next.restore`.
  - Step 4: `varlatchd admin kek verify --file /keys/root-kek-next.restore`,
    through `docker exec <container>` or the one-off form. If it exits with
    status 3 (the positive mismatch line above) or names another version,
    the source passed its check in step 3, so the install failed: remove
    only the installed copy
    (`sudo shred -u /srv/varlatch/keys/root-kek-next.restore`), keep
    `$dir/out/root-kek`, fix the cause (for example the keys directory path,
    its permissions, or free space), and install it again. On any other
    failure remove nothing: fix the cause and run the check again. Keep
    `$dir/out/root-kek` until the installed copy passes this check.
  - Step 5: `sudo cmp /srv/varlatch/keys/root-kek-next "$dir/root-kek-next.changed" && sudo mv -T /srv/varlatch/keys/root-kek-next.restore /srv/varlatch/keys/root-kek-next`,
    then `rotate status` as above. If `cmp` reports a difference, nothing
    was renamed: copy `root-kek-next` again as in step 2 under a new name
    and compare against that copy, as above.
  - Steps 6 and 7: start the container if it is stopped, then run
    `admin backup run` (if needed) and `rotate finish` through `docker exec`;
    `finish` prints the `admin kek promote` one-off container, which you run
    as in step 8 of the image steps. Then start the container.
  - Step 8: once the container runs on version N alone, check every file
    in `$dir` (and in each earlier recovery directory) with the image
    commands in
    [Before you remove a recovery directory](#before-you-remove-a-recovery-directory),
    move into your escrow storage each file that is not a spare copy (the
    changed file is the only copy of what `root-kek-next` held), then
    remove the directory with the same `find ... shred` and `rm -r`
    command; if `rotate status` does not show `root-kek` holding version N
    with `root-kek-next` absent, keep it as above.
- **HMAC consequence on abort:** approvals requested and `Idempotency-Key`
  values recorded between the start of `rewrapping` and the start of the abort
  were keyed under version N+1 and stop matching once version N+1 is unloaded.
  Open approvals from that window must be requested again, and retries with
  those `Idempotency-Key` values are refused with `IDEMPOTENCY_CONFLICT`.
  `abort` prints the exact time window.

After the switch has committed, `abort` is refused by design (the reason to
rotate is often that version N is no longer trusted). To replace version N+1,
finish the current rotation and rotate forward to version N+2.

## Backups and keeping old keys

Rotation never modifies existing backup archives. An archive made under version
N still needs Root KEK version N (and its Backup Encryption Key) to restore for
as long as that archive is kept, including any bucket retention or Object Lock
period.

Varlatch never deletes an escrowed key and never tells you an old key is safe to
discard. `varlatchd admin backup status` lists retained archives and the Root
KEK versions each archive requires; `varlatch doctor` names the newest retained
archive per Root KEK version so you can see which versions retained archives
still require. When `varlatchd` is not running, `varlatch doctor`'s
`kek.rotation` check reports `UNKNOWN` as advisory (unless a `root-kek-next`
file is present on disk, which fails as advisory).

If you restore an older archive made under version N, configure version N as the
installation's Root KEK to restore it, and rotate again afterward if version N
was retired due to exposure. `admin kek restore` and `admin kek combine` refuse
to write a non-active version to the configured active `root_kek_file` path
(including through relative paths, symlinked directories, or symlinks such as
dangling links when the active key file is missing), so write restored
non-active keys to a separate path such as `root-kek-next` or a restore path.

## Upgrades and rolling back past 0.53.0

**No upgrade, rollback, schema update, or migration while a rotation is open.**
`varlatch upgrade` (and the dashboard Release tab), `varlatch upgrade
--rollback`, container image automatic schema upgrades, `admin schema upgrade`,
and `admin migrate` refuse while a rotation is in progress, pending, or
unfinished (switched but not yet finished). Check `varlatchd admin kek rotate
status` and finish or abort the rotation first.

**Rolling back a container image by hand during a rotation.** If a container
deployment is manually pointed back to an older image tag (such as `0.52.0`)
while a rotation is open, the older image loads only `/keys/root-kek` and fails
per request for any Organization already rewrapped to version N+1 (it never
serves wrong data). Redeploy the release that started the rotation so it can
resume and finish or abort cleanly.

**Rolling back past 0.53.0 on a rotated installation.** Schema 10 is
rollback-safe: a finished rotation (for example on version 2) opens in 0.52.0
with the new key, because envelope formats, AAD, and `installation.kek_canary`
are unchanged. However, releases older than 0.53.0 leave new Organizations'
`root_kek_version` column at its default (`1`). While running 0.52.0 after a
rotation:

- Existing and newly created Organizations serve normally (0.52.0 has one key
  and ignores the version column).
- Any Organization created while on 0.52.0 is wrapped under version 2 but
  labelled `1`, which causes 0.52.0's backup check to refuse with an outstanding
  rewrap error (`ErrRewraps`), blocking both scheduled backups and `varlatch
  upgrade`'s pre-upgrade snapshot.

An installation that has never rotated (version 1) is unaffected. To clear the
mislabelled Organizations and restore backups:

- **In the container image:** redeploy 0.53.0 or newer. On start, `varlatchd`
  trial-opens each mislabelled Organization KEK against its loaded key, updates
  its `root_kek_version` label, records `installation.kek_version_relabelled`,
  and backups work again.
- **On a systemd host:** stop `varlatchd`, run a `0.53.0+` `varlatchd` binary
  offline to relabel (either the binary kept by `varlatch upgrade --rollback`
  at `/usr/local/lib/varlatch/releases/<version>/varlatchd`, or a freshly
  downloaded and verified `0.53.0+` release binary), start `varlatchd`, then
  run `varlatch upgrade`:

  ```sh
  sudo systemctl stop varlatchd
  sudo /usr/local/lib/varlatch/releases/<version>/varlatchd admin kek relabel
  sudo systemctl start varlatchd
  sudo varlatch upgrade
  ```

## Troubleshooting

### Systemd fails with `243/CREDENTIALS`

If `/etc/varlatch/root-kek-next` was removed by hand while
`/etc/systemd/system/varlatchd.service.d/rotation.conf` still exists, systemd
fails to start `varlatchd` with `status=243/CREDENTIALS` before `varlatchd`
runs. If a restart after `rotate finish` fails with `243/CREDENTIALS`, run
`sudo systemctl daemon-reload` and `sudo systemctl restart varlatchd`.

On a protected installation the same status also means that systemd could not
decrypt a credential. Find and replace the one that does not open as in
[Putting a key back on a protected installation](#putting-a-key-back-on-a-protected-installation),
not with the plain files below.

Check the rotation state offline as `root`:

```sh
sudo varlatchd admin kek rotate status
```

Before you restore a key into `/etc/varlatch/root-kek-next` below, look at
what is there as in
[Before you write over a key file](#before-you-write-over-a-key-file). Write
straight to it only when it is absent (the usual case here, since it was
removed by hand). If it exists and does not already hold the version you
need, never write over it: restore into `/etc/varlatch/root-kek-next.restore`
instead and rename it over as described there.

- If the rotation already switched to N+1 and `root-kek` still holds retired N,
  restore N+1 from escrow into `/etc/varlatch/root-kek-next` (`0600`, `root:root`),
  then run `sudo varlatchd admin kek rotate finish`. How you restore depends on
  your escrow method:
  - Plain copy: copy the 64-hex key to `/etc/varlatch/root-kek-next` with
    mode `0600` owned by `root:root`, from a working copy of your escrow
    (the original stays in your escrow storage):
    `sudo install -m 600 -o root -g root /root/root-kek-vN.escrow /etc/varlatch/root-kek-next`.
  - Passphrase escrow: `sudo varlatchd admin kek restore --in <blob> --out /etc/varlatch/root-kek-next`.
  - Shamir shares: `sudo varlatchd admin kek combine --out /etc/varlatch/root-kek-next`, then type or paste one share per line and press Ctrl-D (shares passed as `--share` arguments stay in your shell history and the sudo log).
- If the rotation was only `pending` (or already aborted), run
  `sudo varlatchd admin kek rotate abort` offline as `root` to remove the
  drop-in, then start `varlatchd` explicitly (`sudo systemctl start varlatchd`)
  because offline `abort` only restarts an already-active unit.
- If the rotation was `rewrapping`, `verifying`, or `aborting`, restore version
  N+1 from escrow to `/etc/varlatch/root-kek-next` (`0600`, `root:root`) using
  one of the three methods above and start `varlatchd`: it resumes
  automatically in the direction recorded in the database.

### `varlatchd` exits 78 at startup during a rotation

Read `sudo journalctl -u varlatchd` and `sudo varlatchd admin kek rotate
status`. The error names the exact rotation state and the missing or mismatched
key version (never key material). Restore the missing version from escrow
(writing the plain hex copy to `/etc/varlatch/root-kek-next` at `0600` root,
running `varlatchd admin kek restore --in <blob> --out <path>`, or running
`varlatchd admin kek combine --out <path>` with one share per line on stdin)
and restart `varlatchd`,
or run `rotate finish` / `rotate abort` offline as `root` as indicated.
Before you write to a key path that already exists, follow
[Before you write over a key file](#before-you-write-over-a-key-file):
`install`, `restore --out` and `combine --out` replace what is there.

### The container exits 78 or stays stopped during a rotation

Read the reason in `docker logs <container>` (or Coolify's logs for the
application), and the rotation state with the one-off `rotate status` from
[Offline commands in the image](#offline-commands-in-the-image). Then, on the
host, in your host keys directory (for example `/srv/varlatch/keys`):

- If a version the state needs is missing from `root-kek-next` (version N+1
  while `pending`, `rewrapping` or `verifying`, or after the switch while
  `root-kek` still holds version N), first look at
  `/srv/varlatch/keys/root-kek-next` as in
  [Before you write over a key file](#before-you-write-over-a-key-file). If
  it exists, never write over it: install the recovered key as
  `root-kek-next.restore` and rename it over as described there. If it is
  absent, copy the key back from your off-host escrow to a new root-only
  file on the host (for example `/root/root-kek-vN.escrow`, a working copy:
  the original stays in your escrow storage), install it with the same
  owner and mode as `root-kek` only if `root-kek-next` is still absent:

  ```sh
  if sudo test -e /srv/varlatch/keys/root-kek-next; then echo "root-kek-next exists: stop"; else sudo install -m 400 -o 65532 -g 65532 /root/root-kek-vN.escrow /srv/varlatch/keys/root-kek-next; fi
  ```

  Check the installed copy with the one-off `admin kek verify --file
  /keys/root-kek-next` (as in
  [Before you write over a key file](#before-you-write-over-a-key-file)): it
  must name the version the state needs (`KEK backup matches this
  installation.` for the active version, or `KEK backup matches Root KEK
  version M (...)` for version M). If it names another version or exits
  with status 3, remove only the copy you just installed (`sudo shred -u
  /srv/varlatch/keys/root-kek-next`), keep the working copy, and find out
  whether that escrow copy is the one you need. On any other failure remove
  nothing and fix the cause. Only once it passes, remove the working copy,
  and start the container:

  ```sh
  sudo shred -u /root/root-kek-vN.escrow
  ```

  For passphrase escrow or Shamir shares, recover the plain key in a one-off
  container as in
  [Recovering a key from escrow in the image](#recovering-a-key-from-escrow-in-the-image),
  install it as `root-kek-next` instead of `root-kek-next.restore` (only
  while `root-kek-next` is absent, with the same `if sudo test -e` guard),
  then check the recovery directory and remove it as shown there.
  A container that starts during `rewrapping`, `verifying` or
  `aborting` resumes in the direction recorded in the database.
- To abandon a rotation that has not switched instead, run the offline
  `rotate abort` before starting the container, as in
  [Aborting before the switch](#aborting-before-the-switch). Never remove
  `root-kek-next` by hand: if the key files were swapped, it holds the
  active key. Run exactly the command `abort` prints (`admin kek promote
  --abort --next-fingerprint <fingerprint>` in a one-off container), then
  start the container. If `abort` says there is nothing to run on the
  host, just start the container. If `abort` refuses, prints no command
  because neither file holds the active version, or `promote --abort`
  refuses, stop and remove nothing: run `rotate status` and follow
  [Aborting before the switch](#aborting-before-the-switch).

## Audit events

All Root KEK rotation events have installation scope and actor `host`, and never
contain key material or hashes of keys:

| Event | When recorded |
| --- | --- |
| `installation.custody_attested` | During `rotate begin` (in the same transaction as inserting the `pending` row for version N+1) |
| `installation.kek_rotation_started` | When `rotate run` transitions `idle` to `rewrapping` (`fromVersion`, `toVersion`) |
| `installation.kek_rotated` | When the switch commits (`fromVersion`, `toVersion`, `organizationsRewrapped`, `durationMs`) |
| `installation.kek_rotation_aborted` | When `rotate abort` finishes (`fromVersion`, `toVersion`, `stage`, `organizationsRewrappedBack`) |
| `installation.kek_retired` | When the retired key leaves the host at `rotate finish`, or on the next single-key start (`version`) |
| `installation.kek_version_relabelled` | When start-time or offline `admin kek relabel` corrects an Organization's version label (`organizationId`, `fromVersion`, `toVersion`) |
