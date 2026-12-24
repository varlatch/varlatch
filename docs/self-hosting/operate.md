# Operate and recover

Day-to-day commands, file layout, Root KEK custody, and break-glass recovery for
a self-hosted Varlatch installation. Looking to install a new server? Start at
[Install Varlatch](../self-hosting.md).

## Common host commands

Host commands run as `root` on the server: no Varlatch sign-in or passkey is
needed.

```sh
sudo systemctl status varlatchd
sudo journalctl -u varlatchd        # server logs, requests included
sudo varlatch doctor                # read-only health check
sudo varlatch admin backup run      # trigger a backup now
sudo varlatch upgrade --check       # check for a newer release
```

| Command | What it does |
| --- | --- |
| `varlatch setup` | Installs, or resumes an interrupted install |
| `varlatch doctor` | [Checks installation health](#health-check) |
| `varlatch upgrade` | [Upgrades with an automatic rollback if checks fail](../operations/upgrade.md) |
| `varlatch move` | [Moves the installation to a new public URL](../operations/move-installation.md) |
| `varlatch admin ...` | Backups, restore resume, maintenance, user re-enrollment, outbound checks, security resets |
| `varlatchd admin ...` | Same commands, plus rarer host tools: keys, break-glass recovery, tailnet |

After editing `/etc/varlatch/varlatchd.conf`, validate it before restarting:

```sh
sudo varlatchd admin config check
sudo systemctl restart varlatchd
```

If the config has an error, `varlatchd` exits with status `78` and names the
bad line in the journal. systemd will not restart it until you fix the file and
run `sudo systemctl start varlatchd`.

## Where files live

| Path | Holds | Owner & mode |
| --- | --- | --- |
| `/usr/local/bin/varlatch` | CLI and host commands | `root`, `0755` |
| `/usr/local/bin/varlatchd` | Server binary (API + dashboard) | `root`, `0755` |
| `/etc/systemd/system/varlatchd.service` | systemd unit | `root`, `0644` |
| `/etc/varlatch/varlatchd.conf` | [Configuration](configuration.md) (no secrets) | `root:varlatch`, `0640` |
| `/etc/varlatch/root-kek`, `/etc/varlatch/backup-key` | The two encryption keys on a file-based installation | `root`, `0600` |
| `/etc/varlatch/root-kek.cred`, `/etc/varlatch/backup-key.cred` | Encrypted systemd credentials on a protected installation | `root`, `0600` |
| `/etc/varlatch/setup.json`, `upgrade.json` | Setup answers and upgrade state | `root` |
| `/var/lib/varlatch` | Database (`varlatch.db`), `backups/`, `upgrades/`, plus `acme/`, `tailnet/`, `cli/` when enabled | `varlatch`, `0700` |
| `/usr/local/lib/varlatch/releases` | Binaries kept from upgrades | `root` |
| `/usr/local/lib/varlatch/snapshots` | Encrypted pre-upgrade snapshots ([retention](../operations/upgrade.md#what-is-kept)) | `root` |

The service runs as the unprivileged `varlatch` user. systemd passes both keys
at startup via `LoadCredential` or `LoadCredentialEncrypted`. The service reads
them from its private credentials directory. Offline admin commands run as root
can decrypt the protected keys in memory before switching to the service user.

## Health check

```sh
sudo varlatch doctor
```

`varlatch doctor` is read-only (changes nothing) and checks readiness, config,
file permissions, free disk space, disk write latency, clock skew, database
integrity, TLS certificate, tailnet state, backups, and key custody
attestations.

The `files.keys` check reports each key's path, owner, permissions and source.
A plain file protected only by its mode is informational. For encrypted systemd
credentials, the check reports the configured protection (`tpm2`, `host` or
`host+tpm2`). It checks file metadata without opening the keys. Use
`varlatchd admin kek verify` as root to check the Root KEK against the installation.
Keep separate off-host copies of both keys for recovery on replacement hardware.
**TPM protection does not protect against root on the running host.** Root can
ask the TPM to decrypt the keys or read them from memory.

Each check reports `PASS`, `FAIL`, or `UNKNOWN` with remediation advice. It
exits `1` if any mandatory check fails; `advisory` checks never change the exit
code. Pass `--json` for scripts.

## Behind your own reverse proxy

When using the **proxy** ingress, `varlatchd` listens on `127.0.0.1:8686` over
plain HTTP and your proxy terminates HTTPS. Your proxy must:

- Forward the **entire root** of the hostname to `127.0.0.1:8686` (a path prefix
  like `/vault` does not work).
- Preserve the `Host` header and allow long-lived streaming responses (the
  dashboard's live updates use a stream).
- Set or append `X-Forwarded-For` with the client IP, and be listed in
  [`trusted_proxies`](configuration.md#trusted_proxies) (setup sets `127.0.0.1,::1`).

## The Root KEK is your responsibility

Every stored value depends on the **Root KEK**, and every backup archive depends
on the **backup key** as well. Losing both the host and either key means the
data cannot be recovered.

- Keep at least **two copies** of each key in separate locations, neither on the
  Varlatch host nor inside your backup bucket (for example, a password manager
  and a paper copy in a safe).
- Keep the Root KEK and backup key **apart from each other**.
- Record your custody attestation so `varlatch doctor` tracks it:

```sh
sudo varlatchd admin kek verify                          # verify the installed key
sudo varlatchd admin kek verify --file /path/to/a/copy   # verify a backup copy without printing it
sudo varlatchd admin custody attest --key root-kek --method copy
sudo varlatchd admin custody attest --key backup-key --method copy
sudo varlatchd admin custody status
```

`--method` is `copy`, `passphrase-escrow`, or `shamir-split`.

To replace the Root KEK in place without downtime, see
[Rotating the Root KEK](../operations/key-rotation.md).

### Encrypting the keys with the TPM

On a server with a TPM 2.0 chip, systemd can keep both keys as encrypted
credentials instead of plain files. systemd decrypts them in memory each time
it starts `varlatchd`.

| | Plain files | Encrypted with the TPM |
| --- | --- | --- |
| A stolen disk, disk image or volume snapshot | opens everything | opens no stored value and no archive, with the exceptions below |
| A copy of `/etc/varlatch` alone | holds both keys | holds no usable key |
| **Root on the running server** | **reads both keys** | **reads both keys** |
| The whole running machine stolen, or a snapshot that includes a virtual TPM | opens everything | can still start and decrypt them |

**It does not protect against root on the running server.** Root can ask the
TPM to decrypt the keys, or read them from memory. A stolen disk also still
shows what the database keeps in plain text, such as names, email addresses and
the audit log.

The encrypted files open on this machine only. If its mainboard or TPM is
replaced, or the TPM is cleared, your off-host copies are the only way to your
data.

**This is new, and so far tested with a software TPM only**, not yet on a
physical chip. That is why it is off unless you choose it. After you turn it on,
restart the whole server once while you have your off-host copies at hand, and
check that `varlatchd` starts. Do the same after a firmware update.

`varlatch setup` offers this when it finds a TPM that works; the default answer
is no. With yes, it never writes its own copies of the keys to the disk as plain
text. Copies you handle as files are plain: those from `--root-kek-out` and `--backup-key-out`, and the
two you give to `--restore`. Put them in a directory only root can read under
`/run`, which is in memory: what was once on the disk can be recovered from it,
or from a snapshot of it. The rest of this section is for a server that already
runs with plain key files.

Check your off-host copies first with `kek verify --file`, as above. The command
refuses until an attestation is recorded for both keys. Then:

```sh
sudo systemd-creds has-tpm2          # the first line must say "yes"
sudo varlatchd admin kek protect --tpm
```

`varlatchd` must be running. The command encrypts both keys and checks that
they open again, restarts `varlatchd` on them, and only then removes the plain
files. If `varlatchd` does not start with the encrypted keys, it goes back to
the plain files. If the command is interrupted, run it again with the same
options: it continues where it stopped.

What can still hold a plain key on the disk:

- **What was there before.** Removing a file does not erase it from the disk, or
  from snapshots and backups of the server made earlier.
  [Rotate the Root KEK](../operations/key-rotation.md) afterwards, so that the
  current one was never there as plain text. No command replaces the backup key
  yet: keep treating older disk copies as if they open every archive.
- **Copies you made yourself**, such as a `root-kek.bak`. The command removes
  only `root-kek` and `backup-key`.
- **Swap and hibernation.** `varlatchd` holds the keys in memory while it runs.
  Turn swap off or encrypt it, and do not hibernate the server.

The unit loads the encrypted keys through
`/etc/systemd/system/varlatchd.service.d/key-protection.conf`. If that file is
lost (`systemctl revert varlatchd` removes it), run the command again with the
same options to put it back, and follow what it prints.

Options (for `varlatch setup`, `--key-protection` takes `tpm2`, `host+tpm2`,
`host` or `off`, and `--tpm2-pcrs` is the same):

- `--tpm --host-key` also binds the keys to systemd's host key, a file in
  `/var/lib/systemd`. Opening them then takes this TPM and this disk.
- `--host-key` alone is for a server without a TPM. The host key is on the same
  disk, so a copy of the whole disk still opens both keys. It only helps against
  a copy of `/etc/varlatch` alone.
- `--tpm2-pcrs <list>` also binds the keys to the state the machine started in,
  for example `7` for the Secure Boot settings and certificates. A change to
  that state then makes the keys unreadable, and `varlatchd` does not start
  until you put them back from your off-host copies. For PCR 7 that can be a
  firmware update, a Secure Boot change or an update of its certificate lists.
  Leave it out unless you need it. Debian 12's systemd (252) opens a TPM
  credential only when it is bound to a PCR, so there it is required.

#### When the encrypted keys no longer open

`varlatchd` does not start when the TPM was cleared, the mainboard was replaced
or the disk was moved to another machine: the encrypted files are then useless,
and only your off-host copies open your data.

- **The disk with `/var/lib/varlatch` is still there.** Encrypt your copies of
  both keys again on this machine:
  [Putting a key back on a protected installation](../operations/key-rotation.md#putting-a-key-back-on-a-protected-installation).
- **The same, on a machine without a TPM.** Use plain key files there. Move the
  encrypted ones out of the way and install your copies, then follow step 2
  [below](#going-back-to-plain-key-files):

  ```sh
  sudo sh -ec 'cd /etc/varlatch; mkdir -m 700 old-keys; mv *.cred old-keys/'
  sudo install -m 600 -o root -g root <Root KEK copy> /etc/varlatch/root-kek
  sudo install -m 600 -o root -g root <backup key copy> /etc/varlatch/backup-key
  ```

- **The server is gone.** Restore an archive on a new one with your copies of
  both keys:
  [Restore on a fresh host](../operations/backup.md#restore-on-a-fresh-host-or-retry-an-interrupted-restore).
  `varlatch setup --restore` can encrypt them with the new server's TPM.

#### Going back to plain key files

You need this to
[roll back](../operations/upgrade.md#go-back) to a release from before encrypted
keys, and before you clear the TPM or replace the mainboard on purpose. Finish
or abort a Root KEK rotation first (`sudo varlatchd admin kek rotate status`).
The keys are then on the disk as plain text again.

1. Decrypt both keys beside the encrypted ones:

   ```sh
   sudo sh -ec 'umask 077; cd /etc/varlatch
     for file in root-kek backup-key root-kek-next.cred; do
       if [ -e $file ]; then echo "stop: /etc/varlatch/$file is there" >&2; exit 1; fi
     done
     for key in root-kek backup-key; do
       systemd-creds --name=$key decrypt $key.cred $key || { rm -f root-kek backup-key; exit 1; }
     done
     sync; echo "Both keys are decrypted."'
   ```

   **Go on only when it says that both keys are decrypted.** When it stops at
   `root-kek-next.cred`, a rotation is open. When it stops at a plain file, that
   is an old copy or what an interrupted run left: move it out of
   `/etc/varlatch`, then run the command again.

2. Have the service load them:

   ```sh
   sudo rm /etc/systemd/system/varlatchd.service.d/key-protection.conf
   sudo systemctl daemon-reload
   sudo systemctl restart varlatchd
   ```

   Go on when you can open the dashboard again. Until then, keep the encrypted
   files.

3. Remove the encrypted files. The command compares them with the plain ones
   first, and removes nothing when a key differs. Until they are gone,
   `varlatchd admin` refuses to work:

   ```sh
   sudo sh -ec 'cd /etc/varlatch
     for key in root-kek backup-key; do
       systemd-creds --name=$key decrypt $key.cred - | cmp - $key
     done
     rm root-kek.cred backup-key.cred; echo "The encrypted files are gone."'
   sudo varlatch doctor
   ```

`sudo varlatchd admin kek protect --tpm` encrypts them again.

### A passphrase-protected copy

`kek export` wraps the Root KEK with a passphrase so the resulting file is safe
to store anywhere (even alongside backups) as long as the passphrase is kept
separately.

```sh
sudo varlatchd admin kek export --passphrase-file /root/passphrase > kek-escrow.json
sudo varlatchd admin kek restore --in kek-escrow.json --out /root/root-kek \
  --passphrase-file /root/passphrase
```

Omit `--passphrase-file` in an interactive terminal to be prompted. On a fresh
host where no database exists yet, `kek restore` writes the key with a warning: run
`kek verify` once the database is restored.

The shell's `>` and the `--out` of `kek restore` and `kek combine` replace a
file that is already there. Write only to names that do not exist yet (`sudo
test -e <path>` tells you): an older `kek-escrow.json` may be the only escrow
of an older Root KEK version, and an earlier `/root/root-kek` may hold a key
you still need. Never shred or overwrite a key file unless a verified copy of
the key it holds survives elsewhere, or it is a working copy you made during
the procedure (see
[Recovering key files safely](../operations/key-rotation.md#recovering-key-files-safely)).

### Shares for several people

`kek split` splits the Root KEK using Shamir secret sharing so any threshold of
shares reconstructs it and fewer reveal nothing:

```sh
sudo varlatchd admin kek split --shares 3 --threshold 2
stty -echo; sudo varlatchd admin kek combine --out /root/root-kek; stty echo
```

`combine` reads shares from stdin (paste one per line, then press `Ctrl-D`).
`stty -echo` stops your terminal from showing them and `stty echo` turns it
back on (run `stty echo` yourself if the command is interrupted). Never pass
shares as CLI arguments, and clear your terminal afterward. As with `restore`,
`--out` replaces an existing file: use a path that does not exist yet.

### Recovering in the container image

In the container image there is no writable place for a recovered key: the
root file system and `/keys` are read-only. Run `restore` or `combine` in a
one-off container from the same image digest as your deployment, with the
deployment's user and mounts, no network, and a private host directory
mounted read-write at `/out` for the output. The example uses the paths
`/srv/varlatch/data`, `/srv/varlatch/keys` and `/srv/varlatch/varlatchd.conf`;
use your deployment's. Make the directory with `mktemp -d` (created
atomically with a unique name, mode `0700`) and give its `out` subdirectory to
the image's user; note the path it prints:

```sh
dir=$(sudo mktemp -d /root/kek-recovery.XXXXXXXXXX) && echo "$dir"
sudo install -d -m 700 -o 65532 -g 65532 "$dir/out"
```

Passphrase escrow: copy the blob in, then run `restore`. It prompts for the
passphrase, so pass `-i` and `-t`:

```sh
sudo install -m 400 -o 65532 -g 65532 kek-escrow.json "$dir/out/kek-escrow.json"
docker run --rm -i -t --user 65532:65532 --network none --read-only \
  -v /srv/varlatch/data:/var/lib/varlatch \
  -v /srv/varlatch/keys:/keys:ro \
  -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
  -v "$dir/out":/out \
  ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek restore --in /out/kek-escrow.json --out /out/root-kek
```

Shamir shares: `combine` reads them from stdin, so pass `-i` (there is no
prompt, so `-t` is not needed). `stty -echo` stops your terminal from showing
the shares; paste one per line, then press `Ctrl-D`, and `stty echo` turns it
back on (run `stty echo` yourself if the command is interrupted):

```sh
stty -echo; docker run --rm -i --user 65532:65532 --network none --read-only \
  -v /srv/varlatch/data:/var/lib/varlatch \
  -v /srv/varlatch/keys:/keys:ro \
  -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
  -v "$dir/out":/out \
  ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek combine --out /out/root-kek; stty echo
```

`docker inspect -f '{{index .RepoDigests 0}}' "$(docker inspect -f
'{{.Image}}' <container>)"` shows the digest of the image the container was
created from (`docker inspect -f '{{.Config.Image}}' <container>` shows it
only when the container was created from an `@sha256:` reference). `restore` and `combine` write a key that matches
an older Root KEK version with only a warning, so when the installation has a
database, check that the recovered key opens the active version before you
install it, then check the installed copy. Keep the recovered copy in
`$dir/out` until the installed `root-kek` itself passes the check.

1. Verify the recovered key:

   ```sh
   docker run --rm --user 65532:65532 --network none --read-only \
     -v /srv/varlatch/data:/var/lib/varlatch \
     -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
     -v "$dir/out":/out:ro \
     ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek verify --file /out/root-kek
   ```

   Go on only if it prints exactly `KEK backup matches this installation.`.
   If it exits with status 3 and prints `KEK verification failed: the key
   does not match this installation (exit status 3).`, the recovered key is
   not this installation's: do not install it. Remove it with
   `sudo shred -u "$dir/out/root-kek"` and recover from another escrow copy.
   If it names an older Root KEK version, it is that version's key, not the
   active one: do not install it, keep it, and recover from another escrow
   copy. Any other failure (exit status 1, or a Docker error: the database
   or the file could not be read) says nothing about the key: remove
   nothing, fix the cause, and run the check again.

2. Install the verified key into your host keys directory, with the owner
   and mode the image expects, never over another key. With the container
   stopped, look at what is there first:

   ```sh
   sudo ls -l /srv/varlatch/keys/root-kek
   ```

   If it exists, check it with step 3's command. If that prints `KEK backup
   matches this installation.`, the active key is already in place: do not
   install anything, and go on to step 3. Any other result means it holds
   another key, possibly the only copy of it (an older version's key, or a
   key the check cannot place): move it into the recovery directory, where
   the check before you remove the directory finds it:

   ```sh
   sudo mv -n /srv/varlatch/keys/root-kek "$dir/root-kek.displaced"
   ```

   Then install the verified key, only while no `root-kek` is there:

   ```sh
   if sudo test -e /srv/varlatch/keys/root-kek; then echo "root-kek exists: stop"; else sudo install -m 400 -o 65532 -g 65532 "$dir/out/root-kek" /srv/varlatch/keys/root-kek; fi
   ```

3. Verify the installed key (`kek verify` without `--file` checks
   `/keys/root-kek`):

   ```sh
   docker run --rm --user 65532:65532 --network none --read-only \
     -v /srv/varlatch/data:/var/lib/varlatch \
     -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
     ghcr.io/varlatch/varlatchd@sha256:<deployed-digest> admin kek verify
   ```

   If the install fails, or this exits with status 3, names another
   version, or says the file does not contain a 32-byte KEK, the key is
   still good (it passed step 1) and only the copy you installed in step 2
   is wrong: remove only that copy (`sudo shred -u
   /srv/varlatch/keys/root-kek`, a working copy made from
   `$dir/out/root-kek`), keep `$dir/out/root-kek`, fix the cause (for
   example the keys directory path, its permissions, or free space), and
   run the last command of step 2 and then step 3 again. On any other
   failure (exit status 1, or a Docker error: the database could not be
   read) remove nothing: fix the cause and run the check again. Do not
   shred `$dir/out/root-kek` until this check passes.

On a new host where no database exists yet, `restore` and `combine` warned
that they could not check the key: install it with step 2 alone, restore the
database, and run step 3 before you start the container.

Once step 3 passes, check every file in the recovery directory as in
[Before you remove a recovery directory](../operations/key-rotation.md#before-you-remove-a-recovery-directory)
(a `root-kek.displaced` you moved there in step 2 may be the only copy of
its key: move it into your escrow storage unless the check shows a verified
copy survives elsewhere), then remove the directory with the plain key in it:

```sh
sudo find "$dir" -type f -exec shred -u {} + && sudo rm -r "$dir"
```

During a Root KEK rotation, install it under the name the
[rotation guide](../operations/key-rotation.md#recovering-a-key-from-escrow-in-the-image)
asks for instead of `root-kek`.

## Break-glass recovery

If everyone loses access to their passkeys, `root` on the host can issue a
one-time recovery link (every invocation is recorded in the audit log):

```sh
sudo varlatchd admin bootstrap-status                          # list installation admins
sudo varlatchd admin recover --identity <identity-id>          # one-time link for an admin
sudo varlatchd admin recover --identity <identity-id> --enable # re-enable a disabled admin
sudo varlatchd admin recover --new-admin                       # only when zero admins are enabled
sudo varlatch admin reenroll --identity <identity-id>          # one-time passkey link for any user
```

Send each link only to that person.

If nobody can approve changing a [security control](../reference/security-controls.md#the-way-back-the-host-operators-reset)
or lifting an [incident freeze](../reference/incident-freeze.md), reset or
unfreeze from the host:

```sh
sudo varlatch admin security reset --org <slug> --all
sudo varlatch admin security reset --org <slug> --control <name>
sudo varlatch admin unfreeze --org <slug> --confirm <slug>
```

> Before relying on incident freeze, keep a deploy/rollback credential for this
> installation outside Varlatch: a freeze blocks every deploy whose credentials
> Varlatch serves.

## Remove an installation

See [Removing Varlatch](../reference/uninstall.md#what-varlatch-puts-on-your-machine)
for the exact cleanup commands.
