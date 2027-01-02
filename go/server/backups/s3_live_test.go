// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

// TestVerifyRemoteAgainstMinIO runs against a live MinIO server (pinned
// cgr.dev/chainguard/minio digest) configured with two separate IAM keys on
// the same bucket:
//   - VARLATCH_TEST_S3_UPLOAD_KEY / VARLATCH_TEST_S3_UPLOAD_SECRET: write-only
//     (s3:PutObject, s3:AbortMultipartUpload under the prefix; cannot read).
//   - VARLATCH_TEST_S3_READ_KEY / VARLATCH_TEST_S3_READ_SECRET: read-only
//     (s3:GetObject, s3:GetObjectVersion, s3:GetObjectRetention; cannot write).
//
// Skips when VARLATCH_TEST_S3_ENDPOINT is unset unless VARLATCH_REQUIRE_S3=1.
func TestVerifyRemoteAgainstMinIO(t *testing.T) {
	endpoint := os.Getenv("VARLATCH_TEST_S3_ENDPOINT")
	if endpoint == "" {
		if os.Getenv("VARLATCH_REQUIRE_S3") == "1" {
			t.Fatal("VARLATCH_REQUIRE_S3=1, but VARLATCH_TEST_S3_ENDPOINT is unset")
		}
		t.Skip("no live S3 server (VARLATCH_TEST_S3_ENDPOINT)")
	}
	bucket := os.Getenv("VARLATCH_TEST_S3_BUCKET")
	uploadID := os.Getenv("VARLATCH_TEST_S3_UPLOAD_KEY")
	uploadSecret := os.Getenv("VARLATCH_TEST_S3_UPLOAD_SECRET")
	readID := os.Getenv("VARLATCH_TEST_S3_READ_KEY")
	readSecret := os.Getenv("VARLATCH_TEST_S3_READ_SECRET")
	if bucket == "" || uploadID == "" || uploadSecret == "" || readID == "" || readSecret == "" {
		if os.Getenv("VARLATCH_REQUIRE_S3") == "1" {
			t.Fatal("VARLATCH_REQUIRE_S3=1, but the bucket or a scoped key is not set (VARLATCH_TEST_S3_BUCKET, VARLATCH_TEST_S3_UPLOAD_KEY/_SECRET, VARLATCH_TEST_S3_READ_KEY/_SECRET)")
		}
		t.Skip("live upload-only/read-only MinIO key env vars not set")
	}

	f := newFixture(t)
	conf := filepath.Join(f.dir, "conf")
	if err := os.Mkdir(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	destJSON, err := json.Marshal(map[string]any{
		"offsite": map[string]any{
			"endpoint":             endpoint,
			"region":               "us-east-1",
			"bucket":               bucket,
			"prefix":               "varlatch/",
			"forcePathStyle":       true,
			"writeCredentialsFile": filepath.Join(conf, "write.json"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeJSON, _ := json.Marshal(backup.Credentials{AccessKeyID: uploadID, SecretAccessKey: uploadSecret})
	readJSON, _ := json.Marshal(backup.Credentials{AccessKeyID: readID, SecretAccessKey: readSecret})
	if err := os.WriteFile(filepath.Join(conf, "destinations.json"), destJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "write.json"), writeJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	readPath := filepath.Join(conf, "read.json")
	if err := os.WriteFile(readPath, readJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.BackupDestinationsFile = filepath.Join(conf, "destinations.json")
	admission := maintenance.Open(f.dir, nil)
	s := f.service(func(o *Options) { o.Admission = admission })

	// 1. Upload with the upload-only key succeeds; status warns unchecked.
	res, err := s.Run(context.Background())
	if err != nil || res.Delivery == nil {
		t.Fatalf("upload with upload-only key: %+v %v", res, err)
	}
	if st, err := s.Status(); err != nil || !slices.Contains(st.Warnings, backup.NoRemoteCheckYet) {
		t.Fatalf("status before remote check: %+v %v", st.Warnings, err)
	}
	if ka := s.KeyAccess(context.Background()); ka.Reads == nil || *ka.Reads {
		t.Fatalf("KeyAccess on MinIO upload-only key: %+v", ka)
	}

	// 2. Remote check with the upload-only key: MinIO refuses it (403), the
	// check fails loudly, and nothing is recorded: still unchecked.
	f.add(time.Minute)
	failRes, err := s.VerifyRemoteWith(context.Background(), "", nil)
	var refused *RemoteRefusedError
	if !errors.As(err, &refused) || failRes.Recorded || strings.Contains(err.Error(), uploadSecret) {
		t.Fatalf("verify-remote with upload-only key: %+v %v", failRes, err)
	}
	if st, _ := s.Status(); !slices.Contains(st.Warnings, backup.NoRemoteCheckYet) {
		t.Fatalf("status after MinIO upload-only refusal: %q", st.Warnings)
	}
	// The read key cannot upload.
	{
		readOnly := backup.NewReadClient(mustDestination(t, f.cfg.BackupDestinationsFile), &backup.ReadKey{AccessKeyID: []byte(readID), SecretAccessKey: []byte(readSecret)}, nil)
		probe := filepath.Join(f.dir, "probe")
		if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := readOnly.Upload(context.Background(), "varlatch/read-key-must-not-write", probe); err == nil {
			t.Fatal("the read-only key uploaded")
		}
	}

	// 3. Remote check with the separate read-only key (loaded via
	// ReadPrivateCredentials) passes, records success, clears the warning,
	// and never leaks the secret.
	f.add(time.Minute)
	readCreds, err := backup.ReadPrivateCredentials(readPath)
	if err != nil {
		t.Fatal(err)
	}
	defer readCreds.Clear()
	okRes, err := s.VerifyRemoteWith(context.Background(), "", &readCreds)
	if err != nil || okRes.ArchiveID != res.ArchiveID || !okRes.Passed() || !okRes.Recorded {
		t.Fatalf("verify-remote with read-only key: %+v %v", okRes, err)
	}
	if st, _ := s.Status(); len(st.Warnings) != 0 {
		t.Fatalf("warnings after passing MinIO remote check: %q", st.Warnings)
	}
}

func mustDestination(t *testing.T, file string) backup.Destination {
	t.Helper()
	d, err := backup.ReadDestination(file, "offsite")
	if err != nil {
		t.Fatal(err)
	}
	return d
}
