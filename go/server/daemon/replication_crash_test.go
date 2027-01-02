// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build crashpoint && linux

package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/replication"
)

type spoolChainSource struct {
	dir string
	cid replica.ChainID
}

func (s *spoolChainSource) Base() (io.ReadCloser, int64, error) {
	f, err := os.Open(filepath.Join(s.dir, replication.SpoolObjectName(s.cid, 0)))
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func (s *spoolChainSource) Segment(seq uint64) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, replication.SpoolObjectName(s.cid, seq)))
}

func (s *spoolChainSource) MaxAvailableSeq() uint64 {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	prefix := s.cid.String() + "-"
	var maxSeq uint64
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".vltrep") {
			continue
		}
		num := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".vltrep")
		if seq, err := strconv.ParseUint(num, 10, 64); err == nil && seq > maxSeq {
			maxSeq = seq
		}
	}
	return maxSeq
}

func readDirOrEmpty(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	return ents
}

type daemonTipInspector struct{}

func (daemonTipInspector) InspectTip(dbPath string) (replica.TipState, error) {
	dsn := "file:" + url.PathEscape(dbPath) + "?mode=ro&immutable=1"
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return replica.TipState{}, err
	}
	defer sdb.Close()
	sdb.SetMaxOpenConns(1)
	conn, err := sdb.Conn(context.Background())
	if err != nil {
		return replica.TipState{}, err
	}
	defer conn.Close()
	tip, err := replication.ReadTipMetadata(context.Background(), conn)
	if err != nil {
		return replica.TipState{}, err
	}
	return replica.TipState{
		AuditPosition:       tip.AuditPosition,
		Idle:                tip.Idle,
		RequiredKeyVersions: tip.RequiredKeyVersions,
	}, nil
}

// TestReplicationDaemonKillAtBaseBeforeStateAndRestart starts a real varlatchd
// subprocess with replication enabled, kills it with SIGKILL at
// replica_base_before_state (leaving a real .vltrep-partial-base-*.db in work/
// and an uncommitted base in spool/), restarts varlatchd, stops it cleanly
// (reaped) before opening the database, and asserts rebase reason, stale temp
// cleanup, spool trim to LastSeq, journal Tree.Root() equality, Rebuilder
// byte-identical match against the live database, and PRAGMA integrity_check.
func TestReplicationDaemonKillAtBaseBeforeStateAndRestart(t *testing.T) {
	in, _ := g7Install(t, t.TempDir())
	bekRaw := bytes.Repeat([]byte{0x44}, 32)
	bek, err := backup.KeyBEK(bekRaw)
	if err != nil {
		t.Fatal(err)
	}
	bekPath := filepath.Join(t.TempDir(), "bek.key")
	if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bekRaw)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	confRaw, err := os.ReadFile(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.conf, append(confRaw, []byte("\nbackup_key_file = "+bekPath+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replication.SaveConfig(filepath.Dir(in.conf), replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}

	// Kill real varlatchd subprocess at replica_base_before_state.
	killDuringDeletion(t, in, replication.CrashBaseBeforeState,
		"VARLATCH_CRASHPOINT_PAUSE="+replication.CrashBaseBeforeState)

	// Confirm the killed process left a .vltrep-partial-base-* snapshot in work/
	// and an uncommitted orphan base object in spool/.
	workDir := filepath.Join(in.data, "replica", "work")
	spoolDir := filepath.Join(in.data, "replica", "spool")
	hadTemp := false
	for _, e := range readDirOrEmpty(t, workDir) {
		if strings.HasPrefix(e.Name(), ".vltrep-partial-base-") {
			hadTemp = true
			break
		}
	}
	if !hadTemp {
		t.Fatalf("expected .vltrep-partial-base-* partial snapshot in %s after SIGKILL at %s", workDir, replication.CrashBaseBeforeState)
	}
	var killedOrphans []string
	for _, e := range readDirOrEmpty(t, spoolDir) {
		if strings.HasSuffix(e.Name(), ".vltrep") {
			killedOrphans = append(killedOrphans, e.Name())
		}
	}
	if len(killedOrphans) == 0 {
		t.Fatalf("expected uncommitted base .vltrep in %s after SIGKILL at %s", spoolDir, replication.CrashBaseBeforeState)
	}

	// Restart varlatchd cleanly, wait until replication commits a new base,
	// then stop and wait for varlatchd to exit (reaped) before inspecting the DB.
	r := start(t, in)
	var st repStatusJSON
	pollUntil(t, 15*time.Second, "daemon replication active after SIGKILL restart", func() bool {
		st = readRepStatusJSON(t, in.conf)
		return st.Running && st.Enabled && st.Capture == "on" && st.ChainID != ""
	})
	r.stop(t)

	// 1. Verify named rebase reason was recorded on restart.
	logs := r.stderr.String()
	if !strings.Contains(logs, "replication startup recovery") || !strings.Contains(logs, `reason="no persisted state"`) {
		t.Fatalf("expected named rebase reason in daemon logs, got:\n%s", logs)
	}

	// 2. Verify all stale .vltrep-* temps were removed.
	for _, sub := range []string{"work", "spool"} {
		dir := filepath.Join(in.data, "replica", sub)
		for _, e := range readDirOrEmpty(t, dir) {
			if strings.HasPrefix(e.Name(), ".vltrep-") {
				t.Fatalf("stale temp %s/%s survived daemon restart", sub, e.Name())
			}
		}
	}

	// 3. Verify state.json committed a clean chain, killed orphan is gone, and
	// spool is trimmed to state.LastSeq.
	store := replication.NewLeafStore(in.data)
	postState, err := store.LoadState()
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if postState.Broken || postState.ChainID.IsZero() {
		t.Fatalf("expected healthy post-restart state, got %+v", postState)
	}
	for _, e := range readDirOrEmpty(t, spoolDir) {
		name := e.Name()
		if !strings.HasSuffix(name, ".vltrep") {
			continue
		}
		for _, old := range killedOrphans {
			if name == old {
				t.Fatalf("killed uncommitted orphan %s survived daemon restart", name)
			}
		}
		prefix := postState.ChainID.String() + "-"
		if !strings.HasPrefix(name, prefix) {
			t.Fatalf("unexpected non-active spool object %s (active=%s)", name, postState.ChainID)
		}
		num := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".vltrep")
		if seq, err := strconv.ParseUint(num, 10, 64); err != nil || seq > postState.LastSeq {
			t.Fatalf("spool object %s exceeds state.LastSeq=%d", name, postState.LastSeq)
		}
	}

	// 4. Verify leaves.bin + journal replay Tree.Root() == state.LastStateDigest.
	cidLeaves, tree, err := store.LoadLeaves(replica.MaxTreePages)
	if err != nil || cidLeaves != postState.ChainID {
		t.Fatalf("LoadLeaves: cid=%s want=%s err=%v", cidLeaves, postState.ChainID, err)
	}
	replayedSeq, trunc, err := store.ReplayJournal(tree, postState.LastSeq)
	if err != nil || trunc || replayedSeq != postState.LastSeq {
		t.Fatalf("ReplayJournal: seq=%d want=%d trunc=%v err=%v", replayedSeq, postState.LastSeq, trunc, err)
	}
	if tree.Root() != postState.LastStateDigest {
		t.Fatalf("replayed Tree.Root() != state.LastStateDigest")
	}

	// 5. Rebuilder byte-identical check + PRAGMA integrity_check on the reaped DB.
	rbRoot := t.TempDir()
	outDir := filepath.Join(rbRoot, "out")
	scratchDir := filepath.Join(rbRoot, "scratch")
	for _, d := range []string{outDir, scratchDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rebuiltPath := filepath.Join(outDir, "rebuilt.db")
	src := &spoolChainSource{dir: spoolDir, cid: postState.ChainID}
	rbRes, err := replica.RebuildChain(src, bek, rebuiltPath, scratchDir, replica.RebuildOptions{
		Inspector: daemonTipInspector{},
	})
	if err != nil {
		t.Fatalf("RebuildChain: %v", err)
	}
	if rbRes.Tip.StateDigest != postState.LastStateDigest {
		t.Fatalf("Rebuilder StateDigest != state.LastStateDigest")
	}

	db, err := storage.Open(context.Background(), storage.Options{Path: filepath.Join(in.data, config.DatabaseFile)})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer db.Close()
	var check string
	if err := db.Reader().QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Fatalf("PRAGMA integrity_check = %q (err=%v)", check, err)
	}
	var liveBuf bytes.Buffer
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		if _, err := c.ExecContext(context.Background(), "BEGIN DEFERRED"); err != nil {
			return err
		}
		defer func() { _, _ = c.ExecContext(context.Background(), "ROLLBACK") }()
		rows, err := c.QueryContext(context.Background(), "SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
		if err != nil {
			return err
		}
		defer rows.Close()
		for expected := uint32(1); rows.Next(); expected++ {
			var pgno uint32
			var data []byte
			if err := rows.Scan(&pgno, &data); err != nil {
				return err
			}
			if pgno != expected {
				return fmt.Errorf("unexpected pgno %d != %d", pgno, expected)
			}
			liveBuf.Write(data)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("read live pages: %v", err)
	}
	gotBytes, err := os.ReadFile(rebuiltPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, liveBuf.Bytes()) {
		t.Fatalf("rebuilt DB (%d bytes) differs from live DB pages (%d bytes)", len(gotBytes), liveBuf.Len())
	}
}
