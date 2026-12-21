# Docker and Coolify

Varlatch ships as a single distroless container image
(`ghcr.io/varlatch/varlatchd`) with its embedded SQLite database and built-in
Tailscale support: no PostgreSQL, Convex, nginx, or sidecar containers.

> **Prefer a plain Linux server?** [Install Varlatch](../self-hosting.md) sets up
> `varlatchd` directly via systemd in three commands with a guided wizard. The
> container image does not have guided setup yet, so you create the key files and
> config once by hand below.

## 1. Prepare directories, keys, and config

Run these commands as `root` on the Docker / Coolify host. The container runs as
uid `65532` (`nonroot`) with a read-only root filesystem and refuses to start if
any key is placed in an environment variable.

```sh
install -d -m 700 -o 65532 -g 65532 /srv/varlatch/data /srv/varlatch/keys

for key in root-kek backup-key; do
  if [ -e /srv/varlatch/keys/$key ]; then echo "/srv/varlatch/keys/$key already exists: kept"; continue; fi
  openssl rand -hex 32 | install -m 400 -o 65532 -g 65532 /dev/stdin /srv/varlatch/keys/$key
done

tee /srv/varlatch/varlatchd.conf >/dev/null <<'EOF'
listen = 0.0.0.0:8686
public_url = https://vault.example.com
trusted_proxies = coolify-proxy
data_dir = /var/lib/varlatch
root_kek_file = /keys/root-kek
backup_key_file = /keys/backup-key
releases = managed
EOF

chown root:65532 /srv/varlatch/varlatchd.conf
chmod 640 /srv/varlatch/varlatchd.conf
```

Replace `https://vault.example.com` with your real HTTPS URL. Outside Coolify,
replace `coolify-proxy` with your reverse proxy container's name or IP.

**Important:**
- **Back up both keys off this host now**, apart from each other. Without
  `root-kek`, every stored secret is unrecoverable; without `backup-key`, no
  backup can be restored.
- **The loop never replaces a key file that is already there.** If it says
  one was kept, that file may hold the only copy of an existing
  installation's key: never delete or overwrite it unless a verified copy
  of that key survives elsewhere.
- **Create `/srv/varlatch/varlatchd.conf` before starting the container**, or
  Docker will create an empty directory at that path and `varlatchd` will fail
  with `EISDIR`.
- **Leave `listen_https` unset** when your proxy terminates TLS. Setting
  `listen_https` together with `listen = 0.0.0.0:8686` exits with status `78`.

## 2. Start the container

### Option A: Coolify

1. In Coolify, create a resource from a **public repository**,
   `https://github.com/varlatch/varlatch`, branch `main`:
   - **Build Pack:** Docker Compose
   - **Base Directory:** `/`
   - **Docker Compose Location:** `/infra/coolify/varlatchd.compose.yml`
   - **Disable automatic deployments** (stateful installation).
2. Set the environment variable that pins the release's image by its digest,
   and for the first deploy in `managed` mode set `VARLATCH_RELEASES_ADOPT=new`
   (or `seed` when adopting an existing database). The digest is the
   `sha256:...` part of the release's `varlatchd-image.txt`, which every
   [release](https://github.com/varlatch/varlatch/releases/latest) has;
   [Verifying a release](../operations/verify-release.md) checks its signature:
   ```sh
   VARLATCH_VARLATCHD_DIGEST=sha256:<64-lowercase-hex-digest>
   VARLATCH_RELEASES_ADOPT=new
   ```
   Once `/readyz` returns `200`, remove `VARLATCH_RELEASES_ADOPT` from Coolify
   and **Redeploy** (a plain restart does not apply environment variable or
   single-file `varlatchd.conf` changes). (If you prefer digest-pinned upgrades
   instead of managed mode, set `releases = pinned` or omit `releases` in
   `varlatchd.conf`, and leave `VARLATCH_RELEASES_ADOPT` unset.)
3. Assign your public domain (matching `public_url`) to the `varlatchd` service
   on port **`8686`**, then click **Deploy**.

> Coolify always mounts the default host paths (`/srv/varlatch/data`,
> `/srv/varlatch/keys`, `/srv/varlatch/varlatchd.conf`); custom path env vars in
> the compose file only work with plain Docker Compose.
>
> `varlatchd.compose.yml` mounts the named volume `varlatch-runtime` at
> `/var/lib/varlatch-runtime` for the launcher's record, floor, verified
> releases, and pre-upgrade snapshots (used in `managed` mode; requires Linux
> 6.2+ with Landlock ABI 3+ and Docker Engine 23.0+). The named volume persists
> across Coolify restarts and redeploys, **but Coolify's default resource
> deletion removes named volumes**. Deleting the resource loses the runtime
> volume's floor and release history; on the next start in `managed` mode, the
> launcher refuses to start until you explicitly adopt again with
> `VARLATCH_RELEASES_ADOPT=seed` (resetting the floor to the higher of
> `0.60.0-0` and the seed's `securityFloor`). Coolify displays the container
> `HEALTHCHECK` (`/opt/varlatch/launcher health`) but does not automatically
> restart unhealthy containers; on a launcher refusal, the launcher stays
> running without exiting (so `restart: unless-stopped` never fires). Inspect
> `docker exec <container> launcher status` when health fails, and **Redeploy**
> (or run `docker compose up -d --force-recreate` in plain Compose) after any
> environment variable or `varlatchd.conf` change: a plain `docker restart` is
> not enough. See
> [Upgrading a container (managed mode)](../operations/upgrade.md#upgrading-a-container-managed-mode).

### Option B: Plain Docker

Start `varlatchd` on your reverse proxy's Docker network and forward your HTTPS
domain to `varlatchd:8686`:

```sh
docker run -d --name varlatchd --network <proxy-network> \
  --restart unless-stopped --read-only --cap-drop ALL \
  --security-opt no-new-privileges --stop-timeout 30 \
  -e VARLATCH_RELEASES_ADOPT=new \
  -v /srv/varlatch/data:/var/lib/varlatch \
  -v varlatch-runtime:/var/lib/varlatch-runtime \
  -v /srv/varlatch/keys:/keys:ro \
  -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
  ghcr.io/varlatch/varlatchd@sha256:<verified-release-digest>
```

`releases = managed` requires Linux 6.2+ with Landlock ABI 3+ and Docker Engine
23.0+, plus the separate writable, executable `varlatch-runtime` volume at
`/var/lib/varlatch-runtime`. Pass `-e VARLATCH_RELEASES_ADOPT=new` once on a
fresh empty data directory (or `-e VARLATCH_RELEASES_ADOPT=seed` once to adopt
an existing database with no pending schema migration), then recreate the
container without `VARLATCH_RELEASES_ADOPT` after `/readyz` answers `200`.
Adoption writes `/var/lib/varlatch-runtime/record.json` before the supervised
`varlatchd` child proves its Landlock sandbox and private channel (in `seed`
mode `admin schema status` checks Landlock first, while the child's channel and
sandbox come after), so a record can exist even after a start that never became
healthy. With a record present, even `releases = pinned` requires Landlock ABI
3+, the runtime volume gates, a verifying recorded release, the private
channel, and a seed matching recorded `current`; to recover from a failed
adoption, recreate the container in `pinned` mode **without**
`/var/lib/varlatch-runtime` mounted (which drops the floor and release
history). If `releases` is unset or set to `pinned` in `varlatchd.conf` with no
record, the container stays in `pinned` mode (upgraded by deploying a newer
image digest; leave `VARLATCH_RELEASES_ADOPT` unset). Inspect launcher state at
any time with `docker exec varlatchd launcher status`. See
[Upgrading a container (managed mode)](../operations/upgrade.md#upgrading-a-container-managed-mode)
and [Moving an existing container to managed mode](../operations/upgrade.md#moving-an-existing-container-to-managed-mode).

## 3. Bootstrap the first administrator

Verify `/readyz` answers `200`, then generate your one-time enrollment link.
Run `docker exec` as `root` on the Docker / Coolify host; `docker ps` shows the
container's name, which starts with `varlatchd` and changes with each deploy in
Coolify:

```sh
curl -fsS https://vault.example.com/readyz
docker exec <container> varlatchd admin bootstrap
```

Open the printed link within 15 minutes to register your passkey. (If it
expires, run `varlatchd admin bootstrap --revoke-unused` for a new one; if
enrollment was interrupted, check `admin bootstrap-status` and run
`admin recover --identity <id>`.)

## 4. Verify keys and run your first backup

```sh
docker exec <container> varlatchd admin kek verify
docker exec <container> varlatchd admin custody attest --key root-kek --method copy
docker exec <container> varlatchd admin custody attest --key backup-key --method copy
docker exec <container> varlatchd admin backup run
docker exec <container> varlatchd admin doctor
```

Next, configure off-host backups ([S3-compatible destinations](../operations/backup.md#s3-compatible-destinations))
by mounting your destinations and key files readable by uid `65532`. Keeping
the destinations file and its write credentials in `/srv/varlatch/keys` (so
they appear under the read-only `/keys` mount) works in `managed` mode too:
managed upgrades accept them on `/keys` or under `/etc/varlatch`, never on the
data or runtime volume. To rotate
the Root KEK later, see
[Rotating the Root KEK in the container image](../operations/key-rotation.md#in-the-container-image-docker-and-coolify).

## Upgrading by digest

For containers in `managed` mode, upgrade from the Release tab or with
`varlatch upgrade --remote` instead: see
[Upgrading a container (managed mode)](../operations/upgrade.md#upgrading-a-container-managed-mode)
(and [Moving an existing container to managed mode](../operations/upgrade.md#moving-an-existing-container-to-managed-mode)
to switch from `pinned` to `managed`).

In `pinned` mode, the pinned image digest **is** the version. (In `managed` mode,
you only update the image digest when a newer launcher is needed, for example
when a release sets `minimumLauncher`, then run the release upgrade from the
Release tab or `varlatch upgrade --remote`.)

1. Look up and verify the new release's digest ([Verifying a release](../operations/verify-release.md)).
2. Take a fresh backup (`docker exec <container> varlatchd admin backup run`) and
   keep a copy off the host.
3. Update `VARLATCH_VARLATCHD_DIGEST` in Coolify (or your `docker run` digest)
   and redeploy.
4. Confirm `GET https://vault.example.com/readyz` returns `200`.

**The database schema (`pinned` mode only).** When the new release has a newer
database schema, `varlatchd` upgrades it when the container starts, before it
serves, and logs `upgraded the database's schema` with the old and new
versions. It does this only when the upgrade is **rollback-safe**: the release
you came from can still open the upgraded database. In `pinned` mode, check
before you deploy by running the new image once, with the running container
left as it is (in `managed` mode, one-off commands without
`/var/lib/varlatch-runtime` refuse with `adoption-required`; upgrade through
the Release tab or `varlatch upgrade --remote` instead):

```sh
docker run --rm --read-only -v /srv/varlatch/data:/var/lib/varlatch \
  -v /srv/varlatch/keys:/keys:ro \
  -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
  ghcr.io/varlatch/varlatchd@sha256:<new-digest> admin schema status
```

Images up to 0.50.2 do not upgrade the schema when they start: on an older
database they stop with `run varlatch upgrade`. For one of them (for example
0.50.0 to 0.50.2), use the by-hand procedure below, or upgrade straight to a
later release.

**Going back (`pinned` mode).** After a rollback-safe upgrade, set the previous
digest again and redeploy: the previous release opens the upgraded database,
and nothing needs restoring. If the previous image is older than `0.60.0`,
**delete any `releases` line** from `varlatchd.conf` first: images before
`0.60.0` reject any `releases` line (even `releases = pinned`) and exit with
status `78` (`unknown setting`). `releases = pinned` and deleting the line are
equivalent only on `0.60.0` and later.

**A release that is not rollback-safe (`pinned` mode only).** Its release notes
say so, and the new container does not start: it stops with a message that its
schema upgrade is not rollback-safe and changes nothing. In `managed` mode,
upgrade through the Release tab or `varlatch upgrade --remote` instead (see
[Approving an irreversible upgrade](../operations/upgrade.md#approving-an-irreversible-upgrade)).
In `pinned` mode, upgrade by hand (these commands mount `varlatchd.conf`
without `/var/lib/varlatch-runtime` and refuse with `adoption-required` when
`releases = managed` is set):

1. Redeploy the previous digest if you already deployed the new one, and take a
   backup with it (`docker exec <container> varlatchd admin backup run`). Keep a
   copy off the host: after an upgrade that is not rollback-safe, it is the only
   way back.
2. Stop the container (in Coolify, stop the resource).
3. Run the new image once on the same volume, keys and configuration:

   ```sh
   docker run --rm --read-only -v /srv/varlatch/data:/var/lib/varlatch \
     -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
     ghcr.io/varlatch/varlatchd@sha256:<new-digest> admin schema upgrade
   ```

4. Set the new digest and deploy, then confirm `/readyz` returns `200`.

To go back after such an upgrade, restore the backup from step 1 with the
previous image ([Restoring a backup in a container](#restoring-a-backup-in-a-container)).

## Restoring a backup in a container

<a id="restoring-from-a-backup"></a>

Read [Backup and recovery](../operations/backup.md#restore-on-a-fresh-host-or-retry-an-interrupted-restore)
first: a restored installation revives credentials revoked since the backup and
starts **held** until you resume it. Keep clients away until you finish cleanup.

<details>
<summary>Step-by-step container restore procedure</summary>

In Coolify, stop the resource and do not deploy it until step 4.

To restore from the hosted backup service on a new host, see
[On a replacement container host](../operations/hosted-backup.md#on-a-replacement-container-host).

> **Managed installs (after an irreversible upgrade):** When restoring the
> pre-upgrade snapshot kept on `/var/lib/varlatch-runtime` (and its `from`
> release files are still in `/var/lib/varlatch-runtime/releases/` at or above
> `record.floor`), stop the container and run the launcher's own restore
> command with the **same image** and the same data, keys, config, and runtime
> volumes mounted:
>
> ```sh
> docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
>   -v /srv/varlatch/data:/var/lib/varlatch -v /srv/varlatch/keys:/keys:ro \
>   -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro \
>   -v varlatch-runtime:/var/lib/varlatch-runtime <image> \
>   launcher restore <operation-id>
> ```
>
> That runs the `from` release's verified binary under Landlock to restore the
> snapshot, updates `record.current` to `from`, marks the restored-from release
> as `undone`, and keeps the launcher floor and release history. `admin backup
> restore` records `installation.restored` directly in the restored database
> (the launcher does not send a separate launcher-channel audit event on
> restore; it records the restore in `record.json` under `lastOperation` and
> logs a `launcher.restore` INFO event). Then start the container (Coolify:
> **Deploy** or **Redeploy**; Compose: `docker compose up -d`, or on an isolated
> network as in steps 2-4 below), review post-snapshot changes, and run
> `docker exec <container> varlatchd admin restore resume`.
>
> **Fallback when the `from` release files are gone (or for another archive):**
> Do **not** mount `/var/lib/varlatch-runtime` when running
> `admin backup restore` directly (its `record.json` points at the newer
> `current` release, so a one-off container with the runtime volume runs the
> newer binary instead of `<image>`), and do not leave `releases = managed` in
> `varlatchd.conf` without the runtime volume (that refuses with
> `adoption-required`). Instead, change `releases = managed` to
> `releases = pinned` (or **delete the `releases` line** if `<image>` is older
> than `0.60.0`), run steps 1-4 below with the **snapshot's release image**
> (pinned by digest) and **without** `/var/lib/varlatch-runtime`, start that
> image pinned and verify `/readyz` returns `200`, and later move back to
> `managed` mode with a **new, empty** runtime volume and
> `VARLATCH_RELEASES_ADOPT=seed`. That manual fallback resets the launcher
> floor (to the higher of `0.60.0-0` and the adopted seed's `securityFloor`)
> and discards its previous release history.

1. Place the `.vltbak` archive in `/srv/varlatch/data/backups/`, comment out
   any `tailnet` lines in `/srv/varlatch/varlatchd.conf`, and restore:

   ```sh
   docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
     -v /srv/varlatch/data:/var/lib/varlatch -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro <image> \
     admin backup restore --in /var/lib/varlatch/backups/ARCHIVE-ID.vltbak
   ```

2. Run the restored server on an isolated Docker network bound to loopback only:

   ```sh
   docker network create varlatch-restore
   docker run -d --name varlatch-restore --network varlatch-restore -p 127.0.0.1:8686:8686 \
     --read-only --cap-drop ALL --security-opt no-new-privileges --stop-timeout 30 \
     -v /srv/varlatch/data:/var/lib/varlatch -v /srv/varlatch/keys:/keys:ro \
     -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro <image>
   ```

3. Reach it locally to revoke compromised credentials, cancel unwanted
   deletions, and rotate secrets. For browser/passkey access (which requires
   your real hostname over HTTPS), front it temporarily with Caddy on the same
   isolated network and tunnel via SSH:

   ```sh
   docker run -d --name varlatch-restore-tls --network varlatch-restore -p 127.0.0.1:8443:443 \
     caddy:2 caddy reverse-proxy --from vault.example.com --to varlatch-restore:8686 --internal-certs
   docker cp varlatch-restore-tls:/data/caddy/pki/authorities/local/root.crt ./restore-ca.crt
   ```

   On your workstation, temporarily trust `restore-ca.crt`, map
   `127.0.0.1 vault.example.com` in `/etc/hosts`, forward
   `sudo ssh -L 443:127.0.0.1:8443 you@the-host`, and open
   `https://vault.example.com`.

   For CLI access without a proxy:

   ```sh
   docker exec varlatch-restore varlatchd admin recover --identity <id> --cli-credential |
     grep -o 'vlt_[A-Za-z0-9_-]*' |
     varlatch login --server http://127.0.0.1:8686 --token-stdin
   ```

   Revoke that temporary CLI credential in the dashboard when finished.

4. Resume background jobs, tear down the temporary containers, uncomment any
   `tailnet` lines, remove the temporary CA/hosts entry on your workstation,
   and deploy normally:

   ```sh
   docker exec varlatch-restore varlatchd admin restore resume
   docker rm -f varlatch-restore-tls varlatch-restore
   docker network rm varlatch-restore
   ```

</details>

## Sharing a small host with Coolify

Coolify's scheduler runs periodic work at the start of every minute, which can
compete for CPU on a 2-core host. See
[Sharing the host with other workloads](requirements.md#sharing-the-host-with-other-workloads)
for `cpu_shares` tuning (`4096`).

> **Upgrading from a 0.23.x Coolify stack?** Follow
> [Migrating from 0.23.x to 0.50](../operations/migrate-to-0.50.md#on-coolify).
