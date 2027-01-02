# Replication

> There is no hosted service to sign up for. To keep backups off your server, use [your own bucket](backup-b2.md). This page is for a server that is already connected to one.

Replication sends changes to the hosted service as your server makes them.
If you lose the server, you can recover what happened since the last full
backup. It is off until you turn it on.

## What it protects

Your server sends an encrypted copy of its whole database once, the
starting copy, and then encrypted changes as it runs. It carries on from
where it was after a restart or a reboot. The service stores what it
receives and does not have the keys to read it.

The latest point you can recover is the last change that reached the service
and passes the restore's checks. A backlog, a failed upload or a
[Root KEK rotation](key-rotation.md), which pauses replication, can leave an
earlier point.

Keep full backups as well. Replication adds to them and does not replace
them:

- **Stored copies have no retention lock.** The service or its storage
  provider could withhold or delete them. [Full backups](hosted-backup.md)
  are locked for as long as they are kept.
- **It copies every change, wanted or not.** A value deleted by mistake, or
  a change made by someone who has your keys, is replicated like any other.
- **It holds the database and the settings, not the host's other files.**
  Plan to set up the [watcher](watcher.md) and the HTTPS certificate again
  on a replacement host.

## Turn it on

You need a server that is already paired for [hosted
backup](hosted-backup.md), and a plan that includes replication. A server
[connected with one code](hosted-backup.md#connect-with-one-code) has it on
already.

1. In the portal, open the server and select **Turn on replication**.
2. On the server:

   ```sh
   sudo varlatch admin replication enable
   ```

   With more than one hosted destination, add `--destination <name>`. In
   a container, see [Set up in a
   container](hosted-backup.md#set-up-in-a-container).
3. Check that it started:

   ```sh
   sudo varlatch admin replication status --json
   ```

   Replication is working once the answer has a `lastRecordedAt`: the time
   of the last upload the service confirmed.
4. Keep what a recovery needs somewhere other than this server:
   - the Backup Encryption Key and the Root KEK. After a Root KEK rotation,
     keep the earlier one too, for as long as copies from before it exist;
   - the Archive Read Key, if the portal offers one, with the archive store's
     address, region and bucket. They let you recover while the portal is
     unavailable.

To stop, run `sudo varlatch admin replication disable`.

## Check it

- **The dashboard:** Server, Backups shows a Replication card once it
  is on, with the last confirmed upload and what is waiting to be sent.
- **`varlatch doctor`** has a replication line that says what is wrong and
  what to do.
- **The self-check:** about once a week, the server downloads its stored
  copy and checks that it is complete, that the key opens it and that it is
  what was sent. If it does not pass, the server sends a new starting copy.
  To check now:

  ```sh
  sudo varlatch admin replication self-check
  ```

  It needs free disk space for the download, and is skipped when there is
  too little.

None of this replaces a restore drill on a spare host.

## Restore on a replacement host

In a container, follow [On a replacement container
host](hosted-backup.md#on-a-replacement-container-host) instead.

**How long it takes.** A restore downloads every stored copy it can use,
so it takes longer the more there is and the slower your connection is.
There is no promised time: run a drill to learn yours.

1. **Keep the old server away.** If it might come back, isolate it first.
   Install `varlatch` and `varlatchd` of the same release, or a newer one, on
   a fresh Linux host. Keep the same public address, so that passkeys go on
   working, and let only administrators reach the host until step 5 is done.
   The restored server answers at once, and access you revoked after the
   recovered point works again.
2. **Run the restore.** Select **Issue a Download Token** on the server's
   portal page and save the token in a private file. Then run setup, with
   absolute paths to your keys:

   ```sh
   sudo varlatch setup --restore-latest --backups host \
     --download-token-file /secure/download-token \
     --root-kek-file /secure/root-kek --backup-key-file /secure/backup-key
   ```

   If the portal is unavailable or does not issue a token, use the Archive
   Read Key, which reads the storage directly:

   ```sh
   sudo varlatch setup --restore-latest --backups host \
     --read-key-file /secure/archive-read-key.json \
     --archive-store <origin>,<region>,<bucket> \
     --root-kek-file /secure/root-kek --backup-key-file /secure/backup-key
   ```

   `--backups host` makes the first backup a local one, so setup can finish
   before the hosted connection is paired again.
3. **Check what it chose.** The restore compares the replica with the newest
   full backup and takes the newest copy that passes its checks. If a full
   backup cannot be downloaded because of the network, or because the service
   is busy or refuses, it stops rather than use an older one: run the same
   command again later. A copy that is missing or damaged is skipped, and an
   older one can then be chosen. Check that the recovery point it reports is
   the one you expect before step 5. If two copies disagree about what happened, it
   asks you to choose:

   | To use | Add |
   | --- | --- |
   | one replica | `--chain <id>` |
   | one exact point of it | `--at <chain>:<sequence>` |
   | full backups only | `--from archive` |
   | replicas only | `--from replica` |

   If a restore is interrupted, run the same command again.
4. **Confirm it is held.** The restored server starts with its background
   work stopped. `sudo varlatch admin restore status` says so.
5. **Review before you open it.** Revoke again what you had revoked after the
   recovered point. Check pending syncs, webhooks, audit exports and
   organization deletions. Then let users reach the server.
6. **Pair again.** In the portal, choose **Pair this server again**, and run
   `sudo varlatch admin backup pair` with the new code. The old server's
   credentials stop working. Run `sudo varlatch admin replication enable` if
   replication is not on, and make a new hosted backup. If you use the
   watcher, [pair it again](watcher.md#pairing) too.
7. **Resume.** `sudo varlatch admin restore resume` starts the background
   work again.

### If a copy of your server may be running

A copy of the server that has its credentials can upload its own starting
copy. When both send, the service notices and warns. When the original has
already stopped, it may not: the copy's data replaces the original's, which
the service normally keeps for another 48 hours. A restore in that time
that sees both asks you to choose. Afterwards it takes the newest copy it
can see, and cannot tell that another one existed.

If you suspect this, act quickly: keep the old host isolated, compare the
recovery points with what you know happened, and use a full backup you trust
when in doubt.
