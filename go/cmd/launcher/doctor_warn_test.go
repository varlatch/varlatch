// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/config"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type logRecord struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
	Error string `json:"error"`
}

func parseJSONLogs(t *testing.T, raw string) []logRecord {
	t.Helper()
	var out []logRecord
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec logRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parsing json log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func isChildOpened(c *fakeChild) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opened
}

func TestDoctorShimWhileServingLogsNoSpuriousUpgradeWarn(t *testing.T) {
	fakeBin := buildFakeChild(t)
	fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	child := newFakeChild(4001, "0.60.0", 18)
	childOpened := make(chan struct{})
	fx.paths.Engine = newFakeEngine()
	fx.paths.RequestRescanInterval = 40 * time.Millisecond
	fx.paths.ChildStarter = &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		go func() {
			for i := 0; i < 200; i++ {
				if isChildOpened(child) {
					close(childOpened)
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		return child, nil
	}}

	dec := &startDecision{
		mode:          config.ReleasesManaged,
		record:        rec,
		recordSummary: summarizeRecord(rec, nil),
		needsRecovery: false,
	}

	var logBuf lockedBuffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runManagedServe(fx.paths, fx.paths.ConfPath, []string{"serve"}, dec, dh, "0.60.0", true, newLogger(&logBuf), io.Discard)
	}()

	select {
	case <-childOpened:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for managed child to open")
	}

	// Run a doctor-style varlatchd shim that holds the shared operation.lock
	// across exec, just like `docker exec <container> varlatchd admin doctor`.
	work := t.TempDir()
	readyFile := filepath.Join(work, "ready")
	doneFile := filepath.Join(work, "done")
	shimCmd := startHelper(t, fx, []string{"/opt/varlatch/varlatchd", "admin", "doctor"},
		"FAKE_CHILD_MODE=hold-lock",
		"FAKE_READY_FILE="+readyFile,
		"FAKE_DONE_FILE="+doneFile,
	)
	if err := shimCmd.Start(); err != nil {
		t.Fatalf("starting doctor shim: %v", err)
	}
	waitForFile(t, readyFile, 5*time.Second)

	// While the shim holds shared operation.lock, simulate periodic
	// launcher-status.json atomic writes (the 5s health poll) and let several
	// periodic rescans elapse.
	for i := 0; i < 3; i++ {
		if err := dh.writeStatusAtomic([]byte(`{"healthy":true,"mode":"managed"}` + "\n")); err != nil {
			t.Fatalf("writeStatusAtomic: %v", err)
		}
		time.Sleep(55 * time.Millisecond)
	}

	if err := os.WriteFile(doneFile, []byte("done"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shimCmd.Wait(); err != nil {
		t.Fatalf("doctor shim exited with error: %v", err)
	}

	// Stop the serving child cleanly and wait for runManagedServe to return.
	child.exitCh <- childExit{Code: exitOK}
	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Fatalf("runManagedServe exited with %d, want %d\nlogs:\n%s", code, exitOK, logBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runManagedServe to exit")
	}

	logs := parseJSONLogs(t, logBuf.String())
	for _, lr := range logs {
		if strings.Contains(lr.Msg, "ended without commit") || strings.Contains(lr.Error, "operation.lock") {
			t.Fatalf("unexpected staged upgrade request log during read-only doctor shim: %+v\nall logs:\n%s", lr, logBuf.String())
		}
		if lr.Level == "WARN" || lr.Level == "ERROR" {
			t.Fatalf("unexpected %s log during read-only doctor shim: %+v\nall logs:\n%s", lr.Level, lr, logBuf.String())
		}
	}
}

func TestAlreadySeenRequestWithDoctorShimLogsNoWarn(t *testing.T) {
	fakeBin := buildFakeChild(t)
	fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stage a request and mark it as already seen in record.json (left on disk
	// after an earlier completed or refused operation).
	req, reqSHA := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
		version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
	})
	recordCompletedOperation(rec, CompletedOperation{
		ID:            "op_prev",
		Kind:          OpKindUpgrade,
		RequestID:     req.ID,
		RequestSHA256: reqSHA,
		From:          "0.60.0",
		To:            "0.61.0",
		Outcome:       "refused",
		Reason:        "previously handled",
		StartedAt:     fx.paths.now().UTC().Format(time.RFC3339),
		FinishedAt:    fx.paths.now().UTC().Format(time.RFC3339),
	})
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	// Hold shared operation.lock like a running doctor shim.
	sharedLock, err := acquireSharedOpLock(fx.paths.RuntimeDir)
	if err != nil {
		t.Fatalf("acquireSharedOpLock: %v", err)
	}
	defer sharedLock.Close()

	// Direct RunClaimedRequest must return errRequestAlreadySeen without
	// failing on the held operation.lock.
	eng := newFakeEngine()
	hs, err := startHealthServer(fx.paths, HealthReport{Mode: config.ReleasesManaged}, dh)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	curChild := newFakeChild(4002, "0.60.0", 18)
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, &fakeSnapshotter{}, &fakeStarter{}, hs, newLogger(io.Discard))
	if _, _, rerr := m.RunClaimedRequest(context.Background(), curChild); !errors.Is(rerr, errRequestAlreadySeen) {
		t.Fatalf("RunClaimedRequest with already-seen request and held lock = %v, want errRequestAlreadySeen", rerr)
	}
}

func TestStagedRequestWithHeldOpLockLogsInfoDebouncedAndRetries(t *testing.T) {
	fx, rec, dh, eng, snap, _, _, hs := setupL3aFixture(t, false)
	hs.Close() // runManagedServe binds its own health socket.

	curChild := newFakeChild(4100, "0.60.0", 18)
	newChild := newFakeChild(4101, "0.61.0", 18)
	var childOpened sync.Once
	openedCh := make(chan struct{})
	var upgraded atomic.Bool
	upgradedCh := make(chan struct{})

	fx.paths.Engine = eng
	fx.paths.Snapshotter = snap
	fx.paths.RequestRescanInterval = 40 * time.Millisecond
	fx.paths.ChildStarter = &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		if rel.Version == "0.60.0" {
			go func() {
				for i := 0; i < 200; i++ {
					if isChildOpened(curChild) {
						childOpened.Do(func() { close(openedCh) })
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
			return curChild, nil
		}
		go func() {
			for i := 0; i < 200; i++ {
				if isChildOpened(newChild) {
					if upgraded.CompareAndSwap(false, true) {
						close(upgradedCh)
					}
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		return newChild, nil
	}}

	dec := &startDecision{
		mode:          config.ReleasesManaged,
		record:        rec,
		recordSummary: summarizeRecord(rec, nil),
		needsRecovery: false,
	}

	var logBuf lockedBuffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runManagedServe(fx.paths, fx.paths.ConfPath, []string{"serve"}, dec, dh, "0.60.0", false, newLogger(&logBuf), io.Discard)
	}()

	select {
	case <-openedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial child to open")
	}

	// Hold shared operation.lock like a running doctor shim, then stage a real
	// fresh upgrade request.
	sharedLock, err := acquireSharedOpLock(fx.paths.RuntimeDir)
	if err != nil {
		t.Fatalf("acquireSharedOpLock: %v", err)
	}

	stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
		version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
	})

	// Wait (with generous headroom) until the first busy-lock deferral is
	// logged, then let several more rescan ticks pass while operation.lock
	// stays held. A slow machine only makes the second window weaker; it
	// cannot fail the test.
	deferDeadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logBuf.String(), "deferring staged upgrade request") {
		if time.Now().After(deferDeadline) {
			t.Fatalf("no busy-lock deferral logged while operation.lock was held\nlogs:\n%s", logBuf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(5 * fx.paths.RequestRescanInterval)

	if upgraded.Load() {
		t.Fatal("upgrade committed while shared operation.lock was still held")
	}

	// Verify the busy lock was logged at INFO (debounced to once) and never at WARN.
	logsWhileHeld := parseJSONLogs(t, logBuf.String())
	busyInfoCount := 0
	for _, lr := range logsWhileHeld {
		if strings.Contains(lr.Msg, "ended without commit") {
			t.Fatalf("unexpected WARN ended without commit while operation.lock held: %+v", lr)
		}
		if lr.Level == "WARN" && strings.Contains(lr.Error, "operation.lock") {
			t.Fatalf("lock contention logged at WARN instead of INFO: %+v", lr)
		}
		if lr.Level == "INFO" && strings.Contains(lr.Msg, "deferring staged upgrade request") {
			busyInfoCount++
		}
	}
	if busyInfoCount != 1 {
		t.Fatalf("expected exactly 1 debounced INFO log for held operation.lock across retries, got %d\nlogs:\n%s", busyInfoCount, logBuf.String())
	}

	// Release the shared lock; the next rescan must retry and commit 0.61.0.
	if err := sharedLock.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-upgradedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("staged upgrade did not commit after operation.lock was released\nlogs:\n%s", logBuf.String())
	}

	newChild.exitCh <- childExit{Code: exitOK}
	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Fatalf("runManagedServe exited %d, want %d\nlogs:\n%s", code, exitOK, logBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runManagedServe to exit")
	}
}

func TestRequestWatcherIgnoresUnrelatedDataDirWrites(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	evCh, stopW, err := startRequestWatcher(dataDir, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("startRequestWatcher: %v", err)
	}
	defer stopW()

	// Drain initial startup trigger.
	select {
	case <-evCh:
	case <-time.After(time.Second):
		t.Fatal("expected initial watcher trigger")
	}

	// Unrelated files in dataDir (including launcher-status.json atomic
	// temp+rename writes) must NOT wake the upgrade-request watcher.
	tmpStatus := filepath.Join(dataDir, ".launcher-status-test.tmp")
	if err := os.WriteFile(tmpStatus, []byte(`{"healthy":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpStatus, filepath.Join(dataDir, launcherchan.StatusFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "release-check.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	select {
	case <-evCh:
		t.Fatal("request watcher fired for unrelated writes in dataDir")
	case <-time.After(150 * time.Millisecond):
	}

	// Writing upgrade-request/request.json must fire immediately.
	reqID := nextL3aReqID()
	req := upgraderequest.NewContainerUpgradeRequest(reqID, "0.61.0", reqID, l3aTestIdentity, time.Now().UTC())
	if err := upgraderequest.WriteContainerRequest(dataDir, req); err != nil {
		t.Fatal(err)
	}
	select {
	case <-evCh:
	case <-time.After(2 * time.Second):
		t.Fatal("request watcher did not fire when upgrade-request/request.json was written")
	}

	// Drain any coalesced second event from mkdir + rename, then verify
	// subsequent writes inside upgrade-request/ to request.json also fire.
	select {
	case <-evCh:
	case <-time.After(50 * time.Millisecond):
	}
	if err := os.Remove(filepath.Join(dataDir, upgraderequest.Dir, upgraderequest.RequestFile)); err != nil {
		t.Fatal(err)
	}
	reqID2 := nextL3aReqID()
	req2 := upgraderequest.NewContainerUpgradeRequest(reqID2, "0.62.0", reqID2, l3aTestIdentity, time.Now().UTC())
	if err := upgraderequest.WriteContainerRequest(dataDir, req2); err != nil {
		t.Fatal(err)
	}
	select {
	case <-evCh:
	case <-time.After(2 * time.Second):
		t.Fatal("request watcher did not fire on second request.json write")
	}
}

func makeInotifyEvent(wd int32, mask uint32, name string) []byte {
	var nameBytes []byte
	if name != "" {
		nameBytes = append([]byte(name), 0)
		for len(nameBytes)%4 != 0 {
			nameBytes = append(nameBytes, 0)
		}
	}
	buf := make([]byte, unix.SizeofInotifyEvent+len(nameBytes))
	binary.NativeEndian.PutUint32(buf[0:4], uint32(wd))
	binary.NativeEndian.PutUint32(buf[4:8], mask)
	binary.NativeEndian.PutUint32(buf[12:16], uint32(len(nameBytes)))
	copy(buf[unix.SizeofInotifyEvent:], nameBytes)
	return buf
}

func TestParseInotifyEvents(t *testing.T) {
	const dataWD, reqWD = 1, 2
	cases := []struct {
		name         string
		buf          []byte
		wantNotify   bool
		wantReattach bool
	}{
		{
			name:         "unrelated status temp file in dataDir",
			buf:          makeInotifyEvent(dataWD, unix.IN_CREATE, ".launcher-status-abc.tmp"),
			wantNotify:   false,
			wantReattach: false,
		},
		{
			name:         "unrelated status rename in dataDir",
			buf:          makeInotifyEvent(dataWD, unix.IN_MOVED_TO, launcherchan.StatusFile),
			wantNotify:   false,
			wantReattach: false,
		},
		{
			name:         "upgrade-request dir created in dataDir",
			buf:          makeInotifyEvent(dataWD, unix.IN_CREATE, upgraderequest.Dir),
			wantNotify:   true,
			wantReattach: true,
		},
		{
			name:         "request.json moved into upgrade-request dir",
			buf:          makeInotifyEvent(reqWD, unix.IN_MOVED_TO, upgraderequest.RequestFile),
			wantNotify:   true,
			wantReattach: false,
		},
		{
			name:         "unrelated temp file in upgrade-request dir",
			buf:          makeInotifyEvent(reqWD, unix.IN_CREATE, ".request.json.tmp"),
			wantNotify:   false,
			wantReattach: false,
		},
		{
			name:         "upgrade-request dir removed",
			buf:          makeInotifyEvent(reqWD, unix.IN_DELETE_SELF, ""),
			wantNotify:   false,
			wantReattach: true,
		},
		{
			name:         "queue overflow triggers notify and reattach",
			buf:          makeInotifyEvent(-1, unix.IN_Q_OVERFLOW, ""),
			wantNotify:   true,
			wantReattach: true,
		},
		{
			name:         "truncated header fails open to notify and reattach",
			buf:          []byte{1, 2, 3},
			wantNotify:   true,
			wantReattach: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotNotify, gotReattach := parseInotifyEvents(tc.buf, dataWD, reqWD)
			if gotNotify != tc.wantNotify || gotReattach != tc.wantReattach {
				t.Fatalf("parseInotifyEvents = (notify=%v, reattach=%v), want (notify=%v, reattach=%v)",
					gotNotify, gotReattach, tc.wantNotify, tc.wantReattach)
			}
		})
	}
}
