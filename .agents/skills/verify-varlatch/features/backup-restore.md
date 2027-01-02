# Backup and restore

An operator takes an encrypted, verified backup of the installation while
it serves, checks that an archive would restore, and puts it back on the
same host: changes made after the archive are gone, and the installation
stays held (no background work) until the operator resumes it.

## Sub-features

- `backup-run` `admin backup run` writes an archive and verifies integrity, compatibility and key match.
- `backup-status` `admin backup status` lists archives with their verification.
- `restore-refused-running` restore refuses while varlatchd runs, and writes nothing.
- `restore-check` `restore --check` says the archive opens with these keys; changes nothing.
- `restore-same-host` restore puts the database back; a value changed after the archive reverts.
- `restore-hold` after a restore the installation is held until `admin restore resume`.

## How to get to it (user POV)

- On the host: `varlatchd admin backup run|status|restore ...` and
  `varlatchd admin restore status|resume`, each with
  `--config <varlatchd.conf>` (a host install also has
  `sudo varlatch admin backup ...`, which runs the same).
- `docs/operations/backup.md` is the operator's guide.

## Driving it with vv

Preconditions:

- Baseline (`$V up`, `$V doctor` healthy). `vv up` configures a backup key
  and `backup_interval = off`, so only manual archives exist.
- The probe value's hashes: `printf %s value-before-backup-0001 | sha256sum`
  is `02561d49…20a7aa`; `printf %s value-after-backup-0002 | sha256sum` is
  `8ac1f4fa…fa057b3`.

- **Value before the backup.** Run
  `$V exec before "printf %s value-before-backup-0001 | varlatch values set RESTORE_PROBE --stdin && varlatch run -- sh -c 'printf %s \"\$RESTORE_PROBE\" | sha256sum'"`.
  Exit 0; hash `02561d49…`.
- **Back up while serving.** Run
  `$V exec backup 'varlatchd admin backup run --json --config "$VV_CONF" | tee "$VV_STATE/last-backup.json" && varlatchd admin backup status --config "$VV_CONF"'`.
  Exit 0; `"verification":{"integrity":true,"compatibility":true,"keyMatch":true,…}`
  and `"capture":{"mode":"online",…}`; status lists the archive.
- **Change after the backup.** Run
  `$V exec after "printf %s value-after-backup-0002 | varlatch values set RESTORE_PROBE --stdin --replace RESTORE_PROBE && varlatch run -- sh -c 'printf %s \"\$RESTORE_PROBE\" | sha256sum'"`.
  Exit 0; hash `8ac1f4fa…`.
- **Refused while running.** Run
  `$V exec restore-running 'varlatchd admin backup restore --in "$(python3 -c "import json,os; print(json.load(open(os.environ[\"VV_STATE\"]+\"/last-backup.json\"))[\"path\"])")" --config "$VV_CONF"'`.
  Exit 1; `varlatchd is running on … stop it before a restore; nothing was written`.
- **Stop, check, restore.** Run `$V stop`, then
  `$V exec restore 'cp "$(python3 -c "import json,os; print(json.load(open(os.environ[\"VV_STATE\"]+\"/last-backup.json\"))[\"path\"])")" "$VV_STATE/archive.vltbak" && varlatchd admin backup restore --in "$VV_STATE/archive.vltbak" --check --config "$VV_CONF" && varlatchd admin backup restore --in "$VV_STATE/archive.vltbak" --config "$VV_CONF"'`.
  Exit 0; `opens with these keys, and this release restores it; nothing was
  changed.`, then `Restore completed for inst_… : the database is restored
  and its canary verified.` and `The installation is held`.
- **Start and confirm the old value.** Run `$V start`, `$V doctor`, then
  `$V exec after-restore "varlatch run -- sh -c 'printf %s \"\$RESTORE_PROBE\" | sha256sum'"`.
  Exit 0; hash `02561d49…` (the pre-backup value).
- **Resume.** Run
  `$V exec resume 'varlatchd admin restore status --config "$VV_CONF"; varlatchd admin restore resume --config "$VV_CONF" && varlatchd admin restore status --config "$VV_CONF"'`.
  `{"held":true,…}`, `Resumed: the installation is no longer held`, `{"held":false}`.

## Gotchas

- Copy the archive out of `$VV_DATA/backups/` before restoring, as the
  operator guide says: the restore replaces the data directory's contents.
- Use `vv stop` / `vv start`, not `vv down`: `down` deletes the data and
  keys the restore needs.
- The CLI credential stays valid across this restore because it was issued
  before the archive. Every change since the archive is lost, revocations
  included (`docs/operations/backup.md`); a journey that issues or revokes
  credentials after the backup must expect that.
- Restore onto another host, S3 destinations (`backup_destinations_file`,
  `verify-remote`, `test-bucket`) and the container image are not mapped:
  they need remote buckets or Docker.
