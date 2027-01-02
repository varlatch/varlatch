// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// A private copy's options: MaxGrowth stops the file's growth with
// SQLITE_FULL, Interrupt stops a statement in the middle, TempInMemory
// keeps temporary files off the disk; without them nothing changes.
func TestPrivateCopyOptions(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T, o Options) *DB {
		t.Helper()
		o.Path = filepath.Join(t.TempDir(), "copy.db")
		db, err := Open(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := db.Write(ctx, func(tx *Tx) error {
			_, err := tx.ExecContext(ctx, "CREATE TABLE pad (b BLOB)")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return db
	}
	tempStore := func(t *testing.T, db *DB) int {
		t.Helper()
		var v int
		if err := db.Write(ctx, func(tx *Tx) error {
			return tx.QueryRowContext(ctx, "PRAGMA temp_store").Scan(&v)
		}); err != nil {
			t.Fatal(err)
		}
		return v
	}

	t.Run("MaxGrowth", func(t *testing.T) {
		db := open(t, Options{MaxGrowth: 1 << 20, TempInMemory: true})
		err := db.Write(ctx, func(tx *Tx) error {
			for range 16 {
				if _, err := tx.ExecContext(ctx, "INSERT INTO pad VALUES (zeroblob(262144))"); err != nil {
					return err
				}
			}
			return nil
		})
		if !IsDiskFull(err) {
			t.Fatalf("4 MiB into a 1 MiB cap: %v", err)
		}
		if v := tempStore(t, db); v != 2 {
			t.Errorf("temp_store %d, want 2 (memory)", v)
		}
	})

	t.Run("Interrupt", func(t *testing.T) {
		interrupt, cancel := context.WithCancel(ctx)
		db := open(t, Options{Interrupt: interrupt})
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		// A statement that would run for minutes.
		err := db.Write(ctx, func(tx *Tx) error {
			_, err := tx.ExecContext(ctx, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) INSERT INTO pad SELECT zeroblob(16) FROM n LIMIT 1000000000")
			return err
		})
		if err == nil || time.Since(start) > 20*time.Second {
			t.Fatalf("interrupted after %s: %v", time.Since(start), err)
		}
		var batch *BatchError
		if !errors.As(err, &batch) {
			t.Errorf("an interrupt fails the batch: %v", err)
		}
	})

	t.Run("none", func(t *testing.T) {
		db := open(t, Options{})
		if db.maxPages != 0 || db.ws.stmt != bg {
			t.Fatalf("a live database got a private copy's settings: %d %v", db.maxPages, db.ws.stmt)
		}
		if v := tempStore(t, db); v == 2 {
			t.Error("temp_store is memory without TempInMemory")
		}
		if err := db.Write(ctx, func(tx *Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO pad VALUES (zeroblob(4194304))")
			return err
		}); err != nil {
			t.Fatalf("no cap without MaxGrowth: %v", err)
		}
	})
}
