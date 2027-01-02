# The offline watcher

> There is no hosted service to sign up for. To keep backups off your server, use [your own bucket](backup-b2.md). This page is for a server that is already connected to one.

A server that is off cannot say so. The offline watcher is an outside
service that `varlatchd` sends a small heartbeat to. When the heartbeats
stop, the watcher service tells the account's contact address that it has
not heard from this server since a given time. It is off unless you pair
the host.

## What it does, and what it does not

It does:
- send one heartbeat every 5 minutes while `varlatchd` is ready (its
  schema is compatible, the Root KEK opens and the installation exists).
  A restored installation that is held still beats and says it is held;
- carry three fields: the Installation ID, a random identifier made when
  `varlatchd` starts, and whether the installation is held. No release,
  no counts, no host name, no clock reading, never a secret;
- show, on the host, whether this server is being watched (doctor, the
  dashboard and `varlatch admin watcher status`), and record each change
  in the audit log.

It does not:
- say a server is down. "Not heard from" covers a host that is off,
  `varlatchd` stopped or not ready (waiting for its key, for instance),
  a host that cannot reach the watcher service, and a credential that
  was removed or ended;
- check that your public listener is reachable from the internet;
- slow `varlatchd` down or stop it. The heartbeat runs on its own, with a
  10-second limit per request. If the watcher service cannot be reached,
  `varlatchd` keeps serving. A missing or bad credential file never stops
  it from starting;
- send email from your server. The watcher service sends the notices.

## Pairing

One code can [connect this and hosted
backup](hosted-backup.md#connect-with-one-code) at once. To pair only the
watcher:

1. In the watcher service's portal, ask for a Watcher Pairing Code for
   this server.
2. On the host, run as root, with the code on standard input:

   ```sh
   sudo varlatch admin watcher pair
   ```

   For a service other than the default one, add `--endpoint` with its
   address, an https origin, unless `varlatchd.conf` has it.
3. `pair` writes the Watcher Credential's file, sets `watcher = on`,
   `watcher_endpoint` and `watcher_credential_file` in `varlatchd.conf`
   (see the [configuration reference](../self-hosting/configuration.md#watcher)),
   and has the running `varlatchd` take them. No restart is needed.

A code that is wrong, expired or already used is refused: get a new one.
If `pair` is interrupted after the service accepted the code, run it again
with the same code: it resumes that pairing.

To stop sending heartbeats:

```sh
sudo varlatch admin watcher unpair
```

`unpair` removes the credential and the three settings. It cannot end the
credential at the watcher service, so the service goes on to report the
server as not heard from until you stop watching it in the portal. Stop it
in the portal first when you take a server out of service.

### In a container

In a container in [managed mode](upgrade.md#upgrading-a-container-managed-mode),
with the code in a file only you can read:

```sh
docker exec -i <container> varlatchd admin watcher pair < pairing-code
docker exec <container> varlatchd admin watcher status
docker exec <container> varlatchd admin watcher unpair
```

Leave the three `watcher` settings out of `varlatchd.conf`: `pair` writes
them, and the credential, to `/var/lib/varlatch-runtime/cloud`, and your
configuration mount stays read-only. They stay through a restart, a redeploy
and a managed upgrade. If the `varlatch-runtime` volume is lost, pair again.
See [where the files are](hosted-backup.md#set-up-in-a-container).

## Status

```sh
varlatch admin watcher status          # or --json
varlatch doctor
```

Both show two things apart:
- **this host's own facts:** whether `varlatchd` was ready and held, when
  it last sent a heartbeat, when one was last accepted, and the last
  failure;
- **what the watcher service said** in its last accepted answer:
  watching, suspended (with its reason) or stopped, or that the host
  must pair again.

Once the watcher is on, the dashboard shows the same, read-only, to
Installation Admins under Server, Watcher. Pairing is never done from the dashboard, so
dashboard code cannot point the heartbeats elsewhere or turn them off.

Doctor's watcher line is advisory: an unwatched server never fails
doctor. With `varlatchd` stopped, doctor and `status` say so and check
only the settings and the credential file. They make no request.

### Coverage

| Coverage | Meaning | What to do |
| --- | --- | --- |
| off | `watcher = off`: nothing is sent | Pair the host to turn it on |
| not paired | the credential file cannot be used (missing, wrong owner or mode, not a credential file) | Pair again |
| not known yet | no heartbeat accepted since `varlatchd` started or the host was paired | Wait a few minutes |
| being watched | a heartbeat was accepted in the last 15 minutes and the service is watching | Nothing |
| monitoring suspended | heartbeats are accepted, but the service has paused monitoring for a while | Nothing on this host: it resumes by itself; the portal says since when |
| not watched | no heartbeat accepted for 15 minutes, or the service stopped watching this server | Check that the host reaches the watcher service; resume a stopped watch in the portal |
| not watched (another installation's credential) | the credential file was copied from another installation | Pair this host with its own code |
| pair again | the service ended this host's credential (`REPAIR_NEEDED`, `INVALID_CREDENTIAL` or `CREDENTIAL_REVOKED`) | Get a new code and run `sudo varlatch admin watcher pair` |

"Not watched" after 15 minutes is counted in elapsed time, not in
attempts. A definite answer from the service (a credential it ended, an
installation that does not match, a stopped watch) says so at once.

### Pair again

When the service ends the credential, the host writes that to a small
record in the data directory, so it reads the same after a restart. It
keeps sending at the normal cadence meanwhile. The record is cleared when
a heartbeat is accepted again or a new pairing succeeds.

### Audit events

`varlatchd` records one installation-level audit event per real change,
with no Organization and no actor, never the credential, a code or the
endpoint:

| Event | When | Metadata |
| --- | --- | --- |
| `installation.watcher_paired` | a credential is in use that was not before | `generation` |
| `installation.watcher_unpaired` | the watcher was turned off | none |
| `installation.watcher_pair_again` | the service ended the credential | `code` |
| `installation.watcher_watched` | the coverage became being watched | `from`, `reason` |
| `installation.watcher_suspended` | the coverage became suspended | `from`, `reason` |
| `installation.watcher_unwatched` | the coverage became not watched | `from`, `reason` |

What was last recorded is kept in `watcher-audit.json` in the data
directory: a restart, or a state that comes back to what was last
recorded, records nothing again. An event that cannot be recorded is
tried again at the next turn, in order, and is not lost when the state
changes meanwhile. If `varlatchd` stops between recording an event and
updating that file, the event is recorded once more when it starts.

## The credential's file

On a Linux host, `pair` writes `watcher-credential.json` beside
`varlatchd.conf`, owned by root and readable by the service's group (mode
`0640`). In a managed container it is on the `varlatch-runtime` volume, the
container user's own (mode `0600`). A path of your
own in `watcher_credential_file` must:
- be absolute and outside `data_dir`;
- be owned by root, as must every directory on its way, and writable by
  no one else (a sticky directory such as `/tmp` may be on the way, not
  the file's own);
- not be a symbolic link: `varlatchd` follows none to it.

A file that breaks these rules is not used, and doctor says why without
reading its content out. Doctor and `status` warn when its mode or owner is
looser than that.

## Who can run the commands

On a Linux host, `pair` and `unpair` run as root and are refused otherwise,
with nothing changed. They write root's files beside `varlatchd.conf`. In a
managed container they run as the container's own user and write to the
`varlatch-runtime` volume. They never write to the data directory, and only
one runs at a time. `status` can be run by anyone.

## What you cannot rely on it for

The watcher is a second opinion, not the authority. Trust the host's
doctor for what the host sent and what it was told. Known limits:
- **A copy of the credential can hide an outage.** The credential is a
  bearer token. A cloned or restored copy of the host, or anyone who read
  the file, can send heartbeats and keep the server looking alive while
  the original is silent. The service notices two processes beating with
  one credential when it can, and warns (`possible_overlap` in its
  answer, shown by `status`). Pairing again ends every copy.
- **The watcher service can be down too.** While it is, nothing is
  watched. When monitoring of all servers is suspended, `status` shows
  "monitoring suspended".
- **Monitoring can be interrupted, and you are told afterwards.** When
  monitoring was interrupted for more than 30 minutes, the account gets
  one notice once it resumes: the last record of it running, when it
  resumed, and that a server that went silent in that time is reported
  one threshold after the resumption.
- **A restart of the watcher service starts every clock again.** A server
  silent across a restart is reported no earlier than one threshold after
  monitoring coverage resumes, which can be later than the restart itself.
  Notices are late in that case, not false.
- **A silent notice can still be false in two cases.** The watcher service
  checks its own public path from two networks before it reports a
  server, but that check does not see:
  - a partial ingress failure that both of its checks avoid (one
    provider's routing, one region), which can keep this host's
    heartbeats out while others arrive;
  - outages of the whole path shorter than one round of its checks, when
    they catch this host's heartbeat and every retry of it for a whole
    threshold.

  When a notice says this server was silent, its doctor and `varlatch
  admin watcher status` say what it sent and when a heartbeat was last
  accepted.
- **Anyone with access to the portal account** can stop watching a
  server. The contact address is told when they do.
- **Reachability is not checked.** A server whose heartbeats arrive can
  still be unreachable for its users.
