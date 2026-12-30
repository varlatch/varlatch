# Install Varlatch

Varlatch is a single program (`varlatchd`) with its own SQLite database,
embedded dashboard, HTTPS certificates, and encrypted backups. It needs no
Docker, no database server, and no other services.

> Someone on your team already runs a server? Skip this page and go to
> [Join a team](join-a-team.md). Prefer containers? Use
> [Docker and Coolify](self-hosting/docker-and-coolify.md) (and see
> [Upgrading a container (managed mode)](operations/upgrade.md#upgrading-a-container-managed-mode)
> for in-container upgrades run by the launcher).

## Install

On a Linux server (amd64 or arm64, with systemd and `sudo`):

```sh
curl -fsSLo install.sh https://varlatch.com/install.sh && sudo sh install.sh --server
```

That downloads `varlatch`, `varlatchd`, and the systemd unit, verifies the
release's cryptographic signature and `SHA256SUMS`, installs both binaries to
`/usr/local/bin`, and launches the interactive `varlatch setup` wizard. It is the
latest release; add `--version <version>` for another one.

Want to inspect the signature with `cosign` before running `install.sh`? See
[Verifying a release](operations/verify-release.md).

## What you need

- **Linux (amd64 or arm64)** with systemd, `curl`, `sha256sum`, and `sudo`
  (1 GiB RAM, 1–2 CPU cores, 5 GB local disk; see
  [Host requirements](self-hosting/requirements.md)).
- **An address for people to reach it** (or none if you are trying it on
  `localhost` first):

| Mode | Address | What you need |
| --- | --- | --- |
| **public** | `https://vault.example.com` (automatic Let's Encrypt HTTPS) | DNS pointing to this host, plus TCP ports `80` and `443` open |
| **proxy** | Whatever your reverse proxy serves (also for LAN or tailnet-only dashboards) | A reverse proxy forwarding the root of the hostname to `127.0.0.1:8686` |
| **localhost** | `http://localhost:8686` (this machine only) | Nothing: great for trying Varlatch in 2 minutes |
| **tailnet** | Your proxy's address, plus `varlatchd` joins your tailnet | A tagged Tailscale auth key ([Tailscale setup](self-hosting/configuration.md#tailscale)) |

Choose your address carefully: passkeys are bound to the hostname, so changing
it later means everyone re-registers their passkey with
[`varlatch move`](operations/move-installation.md).

## What `varlatch setup` does

1. Creates the `varlatch` system user and benchmarks local disk write latency.
2. Generates the **Root KEK** (encrypts stored values) and **backup key**
   (encrypts backups), readable by `root` only.
3. Writes `/etc/varlatch/varlatchd.conf` and starts `varlatchd.service`.
4. Prints a one-time link to register the first administrator's passkey, and
   waits until you complete it. The name you type there is yours in Varlatch.
5. Displays both recovery keys **once** and asks you to confirm you saved them
   off this host (apart from each other). Without both keys, no backup can be
   restored. If the server has a TPM (a security chip), setup first offers to
   [encrypt its own copies with it](self-hosting/operate.md#encrypting-the-keys-with-the-tpm),
   so that a stolen disk does not open your data.
6. Runs the first encrypted backup, verifies it, and runs `varlatch doctor`. You see its whole report only if something Varlatch
   needs is wrong.

To send backups off this server, choose **To an off-server bucket** and
press Enter to create the files. Have the S3 endpoint, region, bucket name
and a key with write access only to `production/` ready. Setup hides the
key and tests an upload before saving it. You can also enter the path to
an [existing destinations file](operations/backup.md#s3-compatible-destinations).

If you keep backups on this host only (the default), setup warns you: losing the
server then loses its backups too. [Send them to a
bucket](operations/backup.md#s3-compatible-destinations), or copy them off the
host yourself.

If setup is interrupted, run `sudo varlatch setup` again: it picks up where it
left off and never overwrites keys it already created.

<details>
<summary>Non-interactive / headless setup (flags for scripts)</summary>

For a bucket, supply `--backups bucket --backup-destinations-file <path>`
and optionally `--backup-destination <name>`. The key stays in the credentials
file. For local backups behind your own reverse proxy, run

```sh
sudo varlatch setup --ingress proxy --public-url https://vault.example.com \
  --backups host --admin-wait 0s --admin-link-out /root/admin-link \
  --root-kek-out /root/root-kek --backup-key-out /root/backup-key
```

It exits `75` twice while waiting for human steps:

1. Open the link written to `/root/admin-link` and register your passkey, then
   run the exact same command again.
2. Copy the keys written to `/root/root-kek` and `/root/backup-key` off this
   host (apart from each other), delete those temporary files, and run the
   command a third time with `--attest` added.

Without a terminal, setup keeps its own copies of the keys as root-only files.
Add `--key-protection tpm2` to encrypt them with the server's TPM. Then also
name files under `/run` instead of `/root` for the two key copies, so that they
stay in memory. They are gone after a restart: copy them off the host first.

On a disk whose 99th-percentile write latency exceeds 10 ms, pass
`--accept-slow-disk` to continue.

</details>

## Try it on your own machine

To try Varlatch before provisioning a server, run the same install
command on your own machine and pick **localhost**. On Linux, run it as it
is. On Windows and on a Mac, run it inside a small Linux system, and
`http://localhost:8686` reaches the server from your usual browser:

- **Windows:** run `wsl --install -d Ubuntu` in PowerShell (Windows may ask for
  a restart), open **Ubuntu** from the Start menu, and run the command
  there. The server stops when the last Ubuntu window closes, and starts again
  when you open one.
- **Mac:** with [Homebrew](https://brew.sh) and [Lima](https://lima-vm.io), then
  run the command in the shell the last line opens. After a restart,
  `limactl start varlatch` starts the server again.

  ```sh
  brew install lima
  limactl start --name=varlatch --mount-none --tty=false
  limactl shell --workdir /tmp varlatch
  ```

Install the CLI outside it, [on Windows or macOS](reference/install-the-cli.md).
If setup says that the disk is slow, you can continue for a trial. Browsers allow
passkeys on `http://localhost`, so you need no domain, certificate, or proxy.

`varlatchd` listens only on `127.0.0.1:8686`. When you're done evaluating,
[Removing Varlatch](reference/uninstall.md#what-varlatch-puts-on-your-machine)
lists the exact cleanup commands, or you can
[move it](operations/move-installation.md) to a real domain later.

## Next steps

1. **Back up off this host:** [Backup and recovery](operations/backup.md) or the
   step-by-step [Backblaze B2 guide](operations/backup-b2.md). Local daily
   backups run automatically, but off-host storage protects you if you lose the
   server.
2. **Connect your first repo:** [Connect a project](set-up-a-project.md) (or
   [Set up with a coding agent](set-up-with-an-agent.md)).
3. **Day-2 operations:** [Operate and recover](self-hosting/operate.md)
   (`varlatch doctor`, key custody, break-glass recovery),
   [Rotating the Root KEK](operations/key-rotation.md),
   [Upgrading](operations/upgrade.md), and
   [Configuration](self-hosting/configuration.md).

> **Upgrading from 0.23.x (Docker Compose)?** Do not run a fresh install: follow
> [Migrating from 0.23.x to 0.50](operations/migrate-to-0.50.md). Legacy Compose
> docs are in [Docker Compose (0.23.x legacy)](../infra/compose/README.md).

<details>
<summary>Moved sections (links from older pages)</summary>

- <a id="first-install"></a>First install: [Install](#install)
- <a id="with-varlatch-setup-recommended"></a>With `varlatch setup`: [Install](#install)
- <a id="existing-installations-varlatch-adopt"></a>`varlatch adopt`: [Docker Compose](../infra/compose/README.md#existing-installations-varlatch-adopt)
- <a id="by-hand"></a>By hand: [Docker Compose](../infra/compose/README.md#by-hand)
- <a id="where-to-keep-the-backup"></a>Where to keep the backup: [Operate and recover](self-hosting/operate.md#the-root-kek-is-your-responsibility)
- <a id="the-root-kek-is-your-responsibility"></a>The Root KEK is your responsibility: [Operate and recover](self-hosting/operate.md#the-root-kek-is-your-responsibility)
- <a id="passphrase-wrapped-escrow-recommended"></a>Passphrase-wrapped escrow: [Operate and recover](self-hosting/operate.md#a-passphrase-protected-copy)
- <a id="shamir-secret-sharing-multi-custodian"></a>Shamir secret sharing: [Operate and recover](self-hosting/operate.md#shares-for-several-people)
- <a id="break-glass-recovery"></a>Break-glass recovery: [Operate and recover](self-hosting/operate.md#break-glass-recovery)
- <a id="backup"></a>Backup: [Backup and recovery](operations/backup.md)
- <a id="upgrade-backup-gated-forward-only"></a>Upgrade: [Upgrading](operations/upgrade.md)
- <a id="outbound-destinations-after-upgrading-to-0220"></a>Outbound destinations after upgrading to 0.22.0: [Docker Compose](../infra/compose/README.md#outbound-destinations-after-upgrading-to-0220)
- <a id="newer-releases-in-the-dashboard"></a>Newer releases in the dashboard: [Upgrading](operations/upgrade.md#newer-releases-in-the-dashboard)
- <a id="health-check-read-only"></a>Health check: [Operate and recover](self-hosting/operate.md#health-check)
- <a id="health-check"></a>Health check: [Operate and recover](self-hosting/operate.md#health-check)
- <a id="optional-tailscale-integration"></a>Tailscale: [Configuration](self-hosting/configuration.md#tailscale)
- <a id="september-2026-upgrade-compatibility"></a>September 2026 upgrade compatibility: [Docker Compose](../infra/compose/README.md#september-2026-upgrade-compatibility)
- <a id="client-addresses-behind-proxies"></a>Client addresses behind proxies: [`trusted_proxies`](self-hosting/configuration.md#trusted_proxies)

</details>
