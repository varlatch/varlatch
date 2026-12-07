// SPDX-License-Identifier: Apache-2.0

package upgrade

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDataOpRejectsSymlinksAndNonRegularInWorkPaths(t *testing.T) {
	t.Run("put-back rejects symlinked original dir without touching live", func(t *testing.T) {
		dataDir := t.TempDir()
		liveDB := []byte("live-db")
		liveWAL := []byte("live-wal")
		if err := os.WriteFile(filepath.Join(dataDir, databaseFile), liveDB, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, databaseFile+walSuffix), liveWAL, 0o600); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, databaseFile), []byte("evil-db"), 0o600); err != nil {
			t.Fatal(err)
		}
		work := filepath.Join(dataDir, "upgrades", "op1")
		if err := os.MkdirAll(work, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(work, originalDir)); err != nil {
			t.Fatal(err)
		}
		_, err := (dataOp{Op: "put-back", DataDir: dataDir, ID: "op1"}).run(fsys{})
		if err == nil {
			t.Fatalf("put-back accepted symlinked original dir")
		}
		gotDB, _ := os.ReadFile(filepath.Join(dataDir, databaseFile))
		gotWAL, _ := os.ReadFile(filepath.Join(dataDir, databaseFile+walSuffix))
		if !bytes.Equal(gotDB, liveDB) || !bytes.Equal(gotWAL, liveWAL) {
			t.Fatalf("put-back touched live files despite symlinked original dir")
		}
	})

	t.Run("put-back rejects symlinked original db and wal without touching live", func(t *testing.T) {
		for _, target := range []string{databaseFile, databaseFile + walSuffix} {
			t.Run(target, func(t *testing.T) {
				dataDir := t.TempDir()
				liveDB := []byte("live-db")
				liveWAL := []byte("live-wal")
				if err := os.WriteFile(filepath.Join(dataDir, databaseFile), liveDB, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dataDir, databaseFile+walSuffix), liveWAL, 0o600); err != nil {
					t.Fatal(err)
				}
				orig := filepath.Join(dataDir, "upgrades", "op2", originalDir)
				if err := os.MkdirAll(orig, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(orig, databaseFile), []byte("orig-db"), 0o600); err != nil {
					t.Fatal(err)
				}
				outside := filepath.Join(t.TempDir(), "elsewhere")
				if err := os.WriteFile(outside, []byte("elsewhere"), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(filepath.Join(orig, target))
				if err := os.Symlink(outside, filepath.Join(orig, target)); err != nil {
					t.Fatal(err)
				}
				_, err := (dataOp{Op: "put-back", DataDir: dataDir, ID: "op2"}).run(fsys{})
				if err == nil {
					t.Fatalf("put-back accepted symlinked %s", target)
				}
				gotDB, _ := os.ReadFile(filepath.Join(dataDir, databaseFile))
				gotWAL, _ := os.ReadFile(filepath.Join(dataDir, databaseFile+walSuffix))
				if !bytes.Equal(gotDB, liveDB) || !bytes.Equal(gotWAL, liveWAL) {
					t.Fatalf("put-back touched live files despite symlinked %s", target)
				}
			})
		}
	})

	t.Run("swap rejects non-regular copy db and symlinked work dir", func(t *testing.T) {
		dataDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dataDir, databaseFile), []byte("live-db"), 0o600); err != nil {
			t.Fatal(err)
		}
		work := filepath.Join(dataDir, "upgrades", "op3")
		if err := os.MkdirAll(filepath.Join(work, originalDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(work, copyDir, databaseFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, originalDir, databaseFile), []byte("orig"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (dataOp{Op: "swap", DataDir: dataDir, ID: "op3"}).run(fsys{}); err == nil {
			t.Fatalf("swap accepted directory at db/varlatch.db")
		}

		// Symlinked upgrades/<id> rejected by begin and copy-database.
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(dataDir, "upgrades", "op4")); err != nil {
			t.Fatal(err)
		}
		if _, err := (dataOp{Op: "begin", DataDir: dataDir, ID: "op4"}).run(fsys{}); err == nil {
			t.Fatalf("begin accepted symlinked upgrades/op4")
		}
		if _, err := (dataOp{Op: "copy-database", DataDir: dataDir, ID: "op4"}).run(fsys{}); err == nil {
			t.Fatalf("copy-database accepted symlinked upgrades/op4")
		}
	})
}
