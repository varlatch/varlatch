// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

const (
	bucketDestinations = EtcDir + "/backup-destinations.json"
	bucketCredentials  = EtcDir + "/bucket-write.json"
)

var destinationName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// askBucket only runs for a new file, after the other answers have passed
// their checks. Neither half of the key is an answer.
func (r *run) askBucket(ctx context.Context) error {
	if !destinationName.MatchString(r.j.Answers.BackupDestination) {
		return &UsageError{"setup: --backup-destination needs a name (letters, digits, - and _)"}
	}
	for _, path := range []string{bucketDestinations, bucketCredentials, ConfigFile} {
		if _, err := os.Lstat(r.path(path)); err == nil {
			return fmt.Errorf("setup: %s already exists. Nothing was replaced. Run setup again with an existing destinations file or move the existing file aside first", path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := r.o.Say("Use a key with write access only to production/ in this bucket. Keep the read key off this server. Setup leaves a small test object under production/bucket-test/."); err != nil {
		return err
	}
	for {
		d, raw, err := r.tryBucket(ctx)
		if err != nil {
			return err
		}
		if raw != nil {
			defer clear(raw)
			return r.stageBucket(d, raw)
		}
	}
}

func (r *run) tryBucket(ctx context.Context) (backup.Destination, []byte, error) {
	d := backup.Destination{Prefix: "production/", ForcePathStyle: true, WriteCredentialsFile: bucketCredentials}
	endpoint, err := r.askValid("S3 endpoint (https://host, Enter for AWS)", strings.TrimSpace, func(s string) error {
		if s == "" {
			return nil
		}
		_, err := backup.HTTPSOrigin(s)
		return err
	})
	if err != nil {
		return d, nil, err
	}
	d.Endpoint = endpoint
	for _, field := range []struct {
		label string
		value *string
	}{{"Region", &d.Region}, {"Bucket name", &d.Bucket}} {
		*field.value, err = r.askValid(field.label, strings.TrimSpace, func(s string) error {
			if s == "" || strings.ContainsAny(s, "/ \t\r\n") {
				return errors.New("enter a name without spaces or slashes")
			}
			return nil
		})
		if err != nil {
			return d, nil, err
		}
	}
	id, err := r.o.Ask.Secret("Upload access key ID (input hidden): ")
	defer clear(id)
	if err != nil {
		return d, nil, err
	}
	secret, err := r.o.Ask.Secret("Secret access key (input hidden): ")
	defer clear(secret)
	if err != nil {
		return d, nil, err
	}
	key := backup.Credentials{AccessKeyID: string(bytes.TrimSpace(id)), SecretAccessKey: string(bytes.TrimSpace(secret))}
	defer key.Clear()
	raw, err := json.MarshalIndent(key, "", "  ")
	if err != nil || len(raw) > backup.MaxCredentialsBytes || key.AccessKeyID == "" || key.SecretAccessKey == "" {
		clear(raw)
		return d, nil, r.o.Say("The upload key is empty or too long. Enter the bucket details again.")
	}
	if err := r.o.Say("Testing the bucket with an upload."); err != nil {
		clear(raw)
		return d, nil, err
	}
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client := backup.NewClient(d, key, hc, backup.WithMaxAttempts(1))
	if err := client.ProbeWrite(ctx, d); err != nil {
		clear(raw)
		if ctx.Err() != nil {
			return d, nil, ctx.Err()
		}
		// The provider's message can contain credentials. Show only known causes.
		return d, nil, r.o.Say("Test upload failed" + backup.StorageErrorDetail(err) + ". Check the endpoint, region, bucket and write access to production/, then try again.")
	}
	return d, raw, nil
}

// The service's group may not exist yet. Keep both files together, root
// only, so a rerun after the answers step needs neither the key nor a PUT.
func (r *run) stageBucket(d backup.Destination, key []byte) error {
	raw, err := json.MarshalIndent(map[string]backup.Destination{r.j.Answers.BackupDestination: d}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.path(EtcDir), 0o750); err != nil {
		return err
	}
	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	r.j.BucketStage = hex.EncodeToString(id[:])
	for path, data := range map[string][]byte{bucketDestinations: raw, bucketCredentials: key} {
		if err := writeNewPrivate(r.stagedBucketFile(path), data); err != nil {
			return err
		}
	}
	// Saving the answers syncs the directory containing both files.
	return r.o.Say("Test upload succeeded.")
}

func (r *run) stagedBucketFile(path string) string {
	return filepath.Join(r.path(EtcDir), "."+filepath.Base(path)+"."+r.j.BucketStage+".tmp")
}

func (r *run) installBucket(gid int) error {
	if r.j.BucketStage == "" {
		return nil
	}
	if id, err := hex.DecodeString(r.j.BucketStage); err != nil || len(id) != 6 {
		return errors.New("setup: invalid bucket staging ID in the journal")
	}
	var staged []string
	for _, path := range []string{bucketCredentials, bucketDestinations} {
		src, dst := r.stagedBucketFile(path), r.path(path)
		staged = append(staged, src)
		if err := os.Link(src, dst); err != nil {
			// A crash after linking either file leaves the same inode.
			a, aerr := os.Lstat(src)
			b, berr := os.Lstat(dst)
			if !errors.Is(err, fs.ErrExist) || aerr != nil || berr != nil || !os.SameFile(a, b) {
				return fmt.Errorf("setup: cannot install %s without replacing a file: %w", path, err)
			}
		}
		f, err := openAuthKey(dst)
		if err != nil {
			return err
		}
		err = r.h.ChownFile(f, 0, gid)
		if err == nil {
			err = f.Chmod(0o640)
		}
		if err == nil {
			err = f.Sync()
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	r.j.BucketStage = ""
	if err := r.saveJournal(); err != nil {
		return err
	}
	for _, path := range staged {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return r.o.Say("Wrote " + bucketDestinations + " and " + bucketCredentials + " (root:varlatch, 0640).")
}
