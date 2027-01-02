// SPDX-License-Identifier: Apache-2.0

//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	journal "github.com/varlatch/varlatch/go/lib/upgradejournal"
)

// The engine's snapshot on a hosted-only web upgrade: the run names the
// request (`--request`), and root re-checks the verification record
// against its own kept copy before anything stops; without the record (or
// with one for other bytes) the snapshot fails. Without Supplied (a bucket
// named) nothing changes: no --request, no record read.
func TestTheSnapshotIsReCheckedByRoot(t *testing.T) {
	for _, c := range []struct {
		name     string
		supplied bool
		record   string // "", "pass", "other-bytes"
		ok       bool
	}{
		{"hosted-only with the run's record", true, "pass", true},
		{"hosted-only without a record", true, "", false},
		{"hosted-only with a record of other bytes", true, "other-bytes", false},
		{"a bucket named", false, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			for _, d := range []string{filepath.Join(root, "bin"), filepath.Join(root, "lib", "varlatch"), filepath.Join(dataDir, "backups")} {
				must(t, os.MkdirAll(d, 0o755))
			}
			must(t, os.Chmod(dataDir, 0o700))
			archive := filepath.Join(dataDir, "backups", suppliedArchive+".vltbak")
			bytes := []byte(strings.Repeat("archive", 100))
			must(t, os.WriteFile(archive, bytes, 0o600))
			sum := sha256.Sum256(bytes)
			id := "upr_" + strings.Repeat("a", 26)
			var ran []string
			u := &Upgrader{BinDir: filepath.Join(root, "bin"), ConfigPath: filepath.Join(root, "varlatchd.conf"), VerifyRemote: true,
				run: func(_ string, args ...string) ([]byte, error) {
					ran = args
					if c.record != "" {
						// The run writes the record as varlatchd does.
						_, record, s, _ := suppliedHostAt(t, dataDir, time.Now())
						p, _ := os.ReadFile(record)
						var pr hosted.Progress
						json.Unmarshal(p, &pr)
						pr.SHA256, pr.Remote.SHA256 = hex.EncodeToString(sum[:]), hex.EncodeToString(sum[:])
						if c.record == "other-bytes" {
							pr.Remote.SHA256 = strings.Repeat("d", 64)
						}
						raw, _ := json.Marshal(pr)
						must(t, os.WriteFile(record, raw, 0o600))
						_ = s
					}
					return json.Marshal(map[string]any{"path": archive, "archiveId": suppliedArchive, "createdAt": time.Now().UTC().Format(time.RFC3339Nano)})
				}}
			if c.supplied {
				u.Supplied = &Supplied{RequestID: id, IdentityKey: suppliedKey()}
			}
			j := &journal.Journal{ID: "u1", From: "0.1.0", DataDir: dataDir}
			err := u.snapshot(context.Background(), j)
			if (err == nil) != c.ok || err != nil && !errors.Is(err, hosted.ErrNotVerified) {
				t.Fatalf("%v", err)
			}
			if slices.Contains(ran, "--request") != c.supplied || c.supplied && ran[slices.Index(ran, "--request")+1] != id {
				t.Fatalf("the run: %v", ran)
			}
		})
	}
}
