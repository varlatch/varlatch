# First off-host backup with Backblaze B2

An installation makes encrypted backups on its own disk without any cloud
storage. A copy off the host is needed to survive losing the host. B2 is one
supported S3-compatible destination; an AWS account is not required.

## Create the bucket and credentials

1. Create a Backblaze B2 account, select your preferred storage region, and
   enable account MFA. Create a **private** bucket with a unique name, such as
   `varlatch-backups-YOURNAME`. Record its **S3 endpoint** and bucket name.
2. Create `varlatch-backup-upload` restricted to that bucket and the filename
   prefix `production/`, with the exact **writeFiles** capability. Use the B2
   CLI below; the GUI's Write Only preset is broader than a backup
   needs. Never configure Varlatch with the account's master key.
3. Create `varlatch-backup-verify` for the same bucket and prefix, with
   **readFiles** access. Keep it off the host, for restores and for checking
   archives from another machine.
4. Save each key ID and application key in a password manager when displayed.
   The application key cannot be retrieved again. Do not paste secrets into
   chat, source control, command arguments, or the destination configuration.

See Backblaze's [bucket quickstart](https://www.backblaze.com/docs/cloud-storage-developer-quick-start-guide)
and [application-key instructions](https://www.backblaze.com/docs/cloud-storage-create-and-manage-app-keys).
Install the [official B2 CLI](https://www.backblaze.com/docs/cloud-storage-command-line-tools)
on your operator workstation and run `b2 account authorize` interactively using
an account credential authorized to create keys. Keep that administrative
credential off the installation's host. Then run:

```sh
b2 key create --bucket YOUR-BUCKET --name-prefix production/ varlatch-backup-upload writeFiles
b2 key create --bucket YOUR-BUCKET --name-prefix production/ varlatch-backup-verify readFiles
```

These commands display each new key ID and secret once: save the output
privately. [B2's capability mapping](https://www.backblaze.com/docs/cloud-storage-s3-compatible-app-keys)
confirms that `writeFiles` covers uploads and multipart completion/abort;
deletion requires the separate `deleteFiles` permission. This uploader addresses
a known bucket and object, so it does not need bucket/object listing rights.
Upload-only credentials are not immutable storage: turn on Object Lock with a
default retention too, after validating your retention needs. The server keeps
only the upload key on disk, and `sudo varlatch admin backup verify-remote`
takes `varlatch-backup-verify` once at check time without storing it:
[Verify the remote copy](backup.md#verify-the-remote-copy-every-30-days) and
[Scoping destination credentials](backup.md#scoping-destination-credentials-per-provider)
explain how.

## Set up the bucket on a new server

In `sudo varlatch setup`, choose **To an off-server bucket** and press Enter
at the destinations file prompt. Enter the S3 endpoint with `https://`, the
region between `s3.` and `.backblazeb2.com`, and the bucket name. At the two
hidden prompts enter the upload key ID and its application key.

Setup tests a write under `production/bucket-test/` and asks again if it
fails. It creates both files below, sets their permissions, configures the
service and runs the first backup. Skip the manual steps and
[verify the uploaded copy](#verify-the-uploaded-copy) with the separate
read key. The test marker stays in the bucket for its retention period.

For an existing server, follow the manual steps below.

<a id="store-credential-files-on-the-operator-host"></a>

## Store the upload key on the host

In an editor, as root, create `/etc/varlatch/bucket-write.json`:

```json
{
  "accessKeyId": "YOUR_UPLOAD_KEY_ID",
  "secretAccessKey": "YOUR_UPLOAD_APPLICATION_KEY"
}
```

The service reads this file itself. Let its group read it, and nobody else:

```sh
sudo chown root:varlatch /etc/varlatch/bucket-write.json
sudo chmod 640 /etc/varlatch/bucket-write.json
```

Never store the read key on this host. The S3 keys give access to storage.
They are **not** the backup key or the Root KEK: keep off-host copies of
those two as the [recovery runbook](backup.md#keys-and-recovery-inputs)
describes.

## Configure Varlatch

Create `/etc/varlatch/backup-destinations.json`, and replace every
placeholder:

```json
{
  "offsite": {
    "endpoint": "https://s3.YOUR-REGION.backblazeb2.com",
    "region": "YOUR-REGION",
    "bucket": "YOUR-BUCKET",
    "prefix": "production/",
    "forcePathStyle": true,
    "writeCredentialsFile": "/etc/varlatch/bucket-write.json"
  }
}
```

Copy the endpoint from B2 rather than guessing it. The region is the segment
between `s3.` and `.backblazeb2.com`.

Add both lines to `/etc/varlatch/varlatchd.conf`:

```ini
backup_destinations_file = /etc/varlatch/backup-destinations.json
backup_destination = offsite
```

Then restart `varlatchd`, test the bucket, and run your first off-host backup:

```sh
sudo varlatchd admin config check
sudo systemctl restart varlatchd
sudo varlatch admin backup test-bucket
sudo varlatch admin backup run
```

With a write-only key, `test-bucket` can confirm delivery but cannot check
retention and recovery, so it exits 1. Keep the key write-only.

## Verify the uploaded copy

Verify the uploaded copy with your off-host read key (prompted with no
echo and never stored on the host; in a container,
`sudo docker exec -it <container> varlatchd admin backup verify-remote --ask`):

```sh
sudo varlatch admin backup verify-remote --ask
```

Periodically download an archive onto an isolated machine and
[rehearse a restore](backup.md#rehearse-a-restore) there: a remote check proves
the copy is intact and opens with your keys, not a full restore drill. For more
options and other S3 providers, see
[Backup and recovery](backup.md#s3-compatible-destinations).

Then choose the bucket's retention. Include an
incomplete-multipart-upload expiry rule. Retain both encryption keys
for as long as any archive needs them. Avoid a lifecycle policy that silently
deletes the only recovery point before a replacement has been checked.
The `writeFiles` upload key can also *hide* files, either with `b2_hide_file`
or by re-uploading a name (the previous version becomes hidden), and a
lifecycle rule deletes hidden versions after `daysFromHidingToDeleting`. Keep
that long enough to notice and unhide, e.g. 30 days rather than 1, or enable
Object Lock on the bucket, so a compromised host cannot erase archives
through the lifecycle.

Safe details to share when asking for setup help: bucket name, endpoint, region,
and file paths. Never share the file contents.
