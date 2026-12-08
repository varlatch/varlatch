// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

func okRuntimeCheck(string, string) launcherchan.RuntimeStatus {
	return launcherchan.RuntimeStatus{
		Mounted:    true,
		Separate:   true,
		Writable:   true,
		Executable: true,
	}
}

func okSandboxProbe(sandboxPolicy) launcherchan.SandboxStatus {
	return launcherchan.SandboxStatus{
		Available: true,
		ABI:       3,
	}
}

func unavailableSandboxProbe(sandboxPolicy) launcherchan.SandboxStatus {
	return launcherchan.SandboxStatus{
		Available: false,
		ABI:       0,
		Reason:    "landlock disabled in test probe",
	}
}

func abi2SandboxProbe(sandboxPolicy) launcherchan.SandboxStatus {
	return launcherchan.SandboxStatus{
		Available: true,
		ABI:       2,
	}
}

func makeAdoptedRecord(t *testing.T, fx seedFixture) *Record {
	t.Helper()
	seed, err := verifySeed(fx.paths, "")
	if err != nil {
		t.Fatalf("verifySeed: %v", err)
	}
	rr, err := publishSeedToRuntime(fx.paths, seed)
	if err != nil {
		t.Fatalf("publishSeedToRuntime: %v", err)
	}
	rec := &Record{
		Format:   RecordFormat,
		Launcher: "0.1.0",
		Current:  rr,
		Floor:    BuiltinMinimumFloor,
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
		t.Fatalf("writeRecordDurably: %v", err)
	}
	return rec
}

func TestRecordWriteAndCrashBeforeRename(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", true, []byte("d-60"), []byte("c-60"))
	rec1 := makeAdoptedRecord(t, fx)

	// Read back initial record.
	got1, rerr := readRecord(fx.paths.RuntimeDir, "0.1.0")
	if rerr != nil || got1 == nil || got1.Current.Version != "0.60.0" {
		t.Fatalf("initial readRecord: rec=%+v err=%v", got1, rerr)
	}

	// Attempt to write an updated record (0.61.0), crashing right before rename.
	rec2 := *rec1
	rr2 := *rec1.Current
	rr2.Version = "0.61.0"
	rec2.Current = &rr2
	rec2.Floor = "0.61.0"

	crashErr := errors.New("simulated crash before rename")
	var seenTmp string
	err := writeRecordDurably(fx.paths.RuntimeDir, &rec2, "0.1.0", func(tmpPath string) error {
		seenTmp = tmpPath
		if _, stErr := os.Stat(tmpPath); stErr != nil {
			t.Errorf("temp file %s missing before rename: %v", tmpPath, stErr)
		}
		return crashErr
	})
	if !errors.Is(err, crashErr) {
		t.Fatalf("writeRecordDurably crash: got %v, want %v", err, crashErr)
	}
	if seenTmp != "" {
		if _, stErr := os.Stat(seenTmp); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("temp file %s not cleaned up after aborted write", seenTmp)
		}
	}

	// Old record MUST remain completely intact.
	after, rerr := readRecord(fx.paths.RuntimeDir, "0.1.0")
	if rerr != nil || after == nil {
		t.Fatalf("readRecord after crash: rec=%+v err=%v", after, rerr)
	}
	if after.Current.Version != "0.60.0" || after.Floor != BuiltinMinimumFloor {
		t.Fatalf("old record corrupted after crash-before-rename: %+v", after)
	}
}

func TestUnusableRecordCases(t *testing.T) {
	writeRaw := func(t *testing.T, dir, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, RecordFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("structural and version refusals", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, nil, nil)
		good := makeAdoptedRecord(t, fx)
		goodBytes, _ := json.Marshal(good)

		cases := []struct {
			name     string
			mutate   func(dir string)
			wantCode string
		}{
			{
				name:     "malformed JSON",
				mutate:   func(dir string) { writeRaw(t, dir, "{not-json") },
				wantCode: "record-parse-error",
			},
			{
				name: "unknown JSON field",
				mutate: func(dir string) {
					var m map[string]any
					_ = json.Unmarshal(goodBytes, &m)
					m["unexpectedField"] = 123
					b, _ := json.Marshal(m)
					writeRaw(t, dir, string(b))
				},
				wantCode: "record-parse-error",
			},
			{
				name:     "trailing data",
				mutate:   func(dir string) { writeRaw(t, dir, string(goodBytes)+"\n{}") },
				wantCode: "record-parse-error",
			},
			{
				name: "newer record format",
				mutate: func(dir string) {
					var m map[string]any
					_ = json.Unmarshal(goodBytes, &m)
					m["format"] = RecordFormat + 1
					m["futureField"] = "still triggers newer launcher"
					b, _ := json.Marshal(m)
					writeRaw(t, dir, string(b))
				},
				wantCode: "record-newer-launcher",
			},
			{
				name: "written by newer launcher version",
				mutate: func(dir string) {
					var m map[string]any
					_ = json.Unmarshal(goodBytes, &m)
					m["launcher"] = "0.2.0"
					b, _ := json.Marshal(m)
					writeRaw(t, dir, string(b))
				},
				wantCode: "record-newer-launcher",
			},
			{
				name: "unknown operation phase requires newer launcher",
				mutate: func(dir string) {
					var m map[string]any
					_ = json.Unmarshal(goodBytes, &m)
					m["operation"] = map[string]any{
						"id":    "op_1",
						"kind":  "upgrade",
						"class": "bounded",
						"from":  "0.60.0",
						"to":    "0.61.0",
						"phase": "future-phase",
					}
					b, _ := json.Marshal(m)
					writeRaw(t, dir, string(b))
				},
				wantCode: "record-operation-unsupported",
			},
			{
				name: "current below floor",
				mutate: func(dir string) {
					var m map[string]any
					_ = json.Unmarshal(goodBytes, &m)
					m["floor"] = "0.61.0"
					b, _ := json.Marshal(m)
					writeRaw(t, dir, string(b))
				},
				wantCode: "record-below-floor",
			},
			{
				name: "symlink record.json",
				mutate: func(dir string) {
					p := filepath.Join(dir, RecordFile)
					_ = os.Remove(p)
					if err := os.Symlink("/etc/hosts", p); err != nil {
						t.Fatal(err)
					}
				},
				wantCode: "record-invalid",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := shortTempDir(t)
				tc.mutate(dir)
				_, rerr := readRecord(dir, "0.1.0")
				if rerr == nil {
					t.Fatalf("expected refusal %s, got nil error", tc.wantCode)
				}
				if rerr.code != tc.wantCode {
					t.Fatalf("got code %q (%s), want %q", rerr.code, rerr.reason, tc.wantCode)
				}
			})
		}
	})

	t.Run("tampered current binary refuses in managed mode without falling back to seed", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, []byte("good-d"), []byte("good-c"))
		makeAdoptedRecord(t, fx)
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(fx.paths.RuntimeDir, "releases", "0.60.0", "varlatchd")
		_ = os.Chmod(binPath, 0o644)
		if err := os.WriteFile(binPath, []byte("tampered-d"), 0o555); err != nil {
			t.Fatal(err)
		}

		p := fx.paths
		p.ProbeLandlock = okSandboxProbe
		p.CheckRuntimeVolume = okRuntimeCheck
		dec := evaluateStart(p, p.ConfPath, nil, newLogger(io.Discard))
		defer dec.closeFiles()
		if dec.refusal == nil || dec.refusal.Code != "record-unverified" {
			t.Fatalf("tampered current: refusal=%+v, want record-unverified", dec.refusal)
		}
		if dec.target != nil {
			t.Fatal("tampered current fell back to a target binary")
		}
	})

	t.Run("unsigned current refused on signed image", func(t *testing.T) {
		// Create unsigned release in runtime dir, then run with a signed image seed.
		ufx := makeSeedFixture(t, "0.60.0", false, []byte("dev-d"), []byte("dev-c"))
		rec := makeAdoptedRecord(t, ufx)

		sfx := makeSeedFixture(t, "0.60.0", true, []byte("signed-d"), []byte("signed-c"))
		sfx.paths.RuntimeDir = ufx.paths.RuntimeDir
		if _, err := verifyRecordedRelease(sfx.paths, rec, "varlatchd"); err == nil || !strings.Contains(err.Error(), "unsigned") {
			t.Fatalf("unsigned current on signed image: got %v, want unsigned refusal", err)
		}
	})

	t.Run("chmod by child on runtime release is reset and still verifies", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, []byte("good-d"), []byte("good-c"))
		rec := makeAdoptedRecord(t, fx)
		binPath := filepath.Join(fx.paths.RuntimeDir, "releases", "0.60.0", "varlatchd")
		// Simulate a Landlocked child chmodding the binary to 0000.
		if err := os.Chmod(binPath, 0o000); err != nil {
			t.Fatal(err)
		}
		got, err := verifyRecordedRelease(fx.paths, rec, "varlatchd")
		if err != nil {
			t.Fatalf("verifyRecordedRelease after chmod 0000: %v", err)
		}
		_ = got.file.Close()
		fi, err := os.Stat(binPath)
		if err != nil || fi.Mode().Perm() != 0o555 {
			t.Fatalf("mode after reset: %v (err=%v), want 0555", fi.Mode().Perm(), err)
		}
	})
}

func TestComputeFloor(t *testing.T) {
	for _, tc := range []struct {
		min, sec string
		want     string
		wantErr  bool
	}{
		{"0.60.0-0", "", "0.60.0-0", false},
		{"0.60.0-0", "0.59.0", "0.60.0-0", false},
		{"0.60.0-0", "0.60.0-rc.1", "0.60.0-rc.1", false},
		{"0.60.0-0", "0.60.0", "0.60.0", false},
		{"0.60.0", "0.60.0-rc.1", "0.60.0", false},
		{"0.60.0", "0.62.1", "0.62.1", false},
		{"bad", "", "", true},
		{"0.60.0", "bad", "", true},
	} {
		got, err := computeFloor(tc.min, tc.sec)
		if (err != nil) != tc.wantErr {
			t.Errorf("computeFloor(%q, %q): err=%v, wantErr=%v", tc.min, tc.sec, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("computeFloor(%q, %q) = %q, want %q", tc.min, tc.sec, got, tc.want)
		}
	}
}

func TestHostilePathDataDirIO(t *testing.T) {
	parent := shortTempDir(t)
	dataPath := filepath.Join(parent, "data")
	outsidePath := filepath.Join(parent, "outside.txt")
	if err := os.Mkdir(dataPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsidePath, []byte("secret-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataPath, "good.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataPath, "big.txt"), bytes.Repeat([]byte("a"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePath, filepath.Join(dataPath, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dataPath, "pipe.fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataPath, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(dataPath)
	if err != nil {
		t.Fatalf("openDataDir: %v", err)
	}
	defer dh.Close()

	// Regular file inside bounds succeeds.
	b, err := dh.readRegular("good.txt", 1024)
	if err != nil || string(b) != "hello" {
		t.Fatalf("readRegular good.txt: %q %v", string(b), err)
	}

	// Hostile paths: symlink, fifo, oversized file, .., absolute path, directory all refused.
	for _, tc := range []struct {
		name  string
		path  string
		limit int64
	}{
		{"symlink", "link.txt", 1024},
		{"fifo", "pipe.fifo", 1024},
		{"oversized", "big.txt", 1024},
		{"dotdot escape", "../outside.txt", 1024},
		{"nested dotdot escape", "sub/../../outside.txt", 1024},
		{"absolute path", outsidePath, 1024},
		{"directory", "sub", 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := dh.readRegular(tc.path, tc.limit); err == nil {
				t.Fatalf("hostile path %s (%q) was accepted", tc.name, tc.path)
			}
		})
	}

	// writeStatusAtomic must replace a planted symlink without following it.
	statusLink := filepath.Join(dataPath, launcherchan.StatusFile)
	if err := os.Symlink(outsidePath, statusLink); err != nil {
		t.Fatal(err)
	}
	if err := dh.writeStatusAtomic([]byte(`{"healthy":true}` + "\n")); err != nil {
		t.Fatalf("writeStatusAtomic over symlink: %v", err)
	}
	fi, err := os.Lstat(statusLink)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("launcher-status.json after atomic write: mode=%v err=%v", fi.Mode(), err)
	}
	outsideAfter, _ := os.ReadFile(outsidePath)
	if string(outsideAfter) != "secret-outside" {
		t.Fatalf("planted symlink target was modified: %q", string(outsideAfter))
	}

	// isEmpty semantics: empty dir and dir with only regular launcher-status.json are empty;
	// symlink at launcher-status.json or any other file is NOT empty.
	emptyDir := filepath.Join(parent, "empty")
	if err := os.Mkdir(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	edh, err := openDataDir(emptyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer edh.Close()

	if ok, err := edh.isEmpty(); err != nil || !ok {
		t.Fatalf("fresh dir isEmpty = %v, %v", ok, err)
	}
	if err := edh.writeStatusAtomic([]byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if ok, err := edh.isEmpty(); err != nil || !ok {
		t.Fatalf("dir with only regular launcher-status.json isEmpty = %v, %v", ok, err)
	}
	_ = os.Remove(filepath.Join(emptyDir, launcherchan.StatusFile))
	if err := os.Symlink(outsidePath, filepath.Join(emptyDir, launcherchan.StatusFile)); err != nil {
		t.Fatal(err)
	}
	if ok, err := edh.isEmpty(); err != nil || ok {
		t.Fatalf("dir with symlink launcher-status.json must not be empty: %v, %v", ok, err)
	}
}

func TestRuntimeMountInfoParsing(t *testing.T) {
	sample := strings.Join([]string{
		"100 1 0:40 / / ro,relatime - overlay overlay ro",
		"101 100 259:2 /srv/varlatch/data /var/lib/varlatch rw,relatime - ext4 /dev/nvme0n1p2 rw",
		"102 100 259:2 /var/lib/docker/volumes/varlatch-runtime/_data /var/lib/varlatch-runtime rw,relatime - ext4 /dev/nvme0n1p2 rw",
		"103 100 259:2 /srv/varlatch/data/nested /var/lib/nested-runtime rw,relatime - ext4 /dev/nvme0n1p2 rw",
		"104 100 0:55 / /var/lib/noexec-runtime rw,noexec,nosuid - tmpfs tmpfs rw",
	}, "\n")
	mounts, err := parseMountInfo(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("parseMountInfo: %v", err)
	}

	dataM, ok := findMountForPath(mounts, "/var/lib/varlatch")
	if !ok || dataM.mountID != 101 {
		t.Fatalf("data mount: %+v ok=%v", dataM, ok)
	}
	rtM, ok := findMountForPath(mounts, "/var/lib/varlatch-runtime")
	if !ok || rtM.mountID != 102 {
		t.Fatalf("runtime mount: %+v ok=%v", rtM, ok)
	}
	// Separate mount on same underlying block device (259:2), disjoint roots -> separate!
	if rtM.mountID == dataM.mountID || pathNested(rtM.root, dataM.root) {
		t.Fatalf("disjoint volume on same block device misclassified as not separate")
	}
	// Nested bind mount inside data dir on same block device -> NOT separate!
	nestedM, _ := findMountForPath(mounts, "/var/lib/nested-runtime")
	if !pathNested(nestedM.root, dataM.root) {
		t.Fatalf("nested bind mount inside data dir was not caught")
	}
	// noexec option detected.
	noexecM, _ := findMountForPath(mounts, "/var/lib/noexec-runtime")
	if !hasMountOption(noexecM, "noexec") {
		t.Fatalf("noexec mount option not detected")
	}
}

// buildSchemaProbeChild compiles a small Go binary that handles
// `admin schema status --json` per environment variable, for testing ADOPT=seed.
func buildSchemaProbeChild(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) >= 4 && os.Args[1] == "admin" && os.Args[2] == "schema" && os.Args[3] == "status" {
		if code := os.Getenv("TEST_SCHEMA_EXIT"); code != "" && code != "0" {
			fmt.Fprintln(os.Stderr, "simulated schema status failure")
			os.Exit(1)
		}
		fmt.Println(os.Getenv("TEST_SCHEMA_JSON"))
		os.Exit(0)
	}
	os.Exit(0)
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(srcDir, "schemaprobe")
	cmd := exec.Command("go", "build", "-o", binPath, filepath.Join(srcDir, "main.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building schema probe child: %v\n%s", err, out)
	}
	b, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestModeRecordAdoptMatrix(t *testing.T) {
	schemaBin := buildSchemaProbeChild(t)

	type matrixCase struct {
		name           string
		modeConf       string // "", "pinned", "managed", "bogus"
		seedVersion    string
		recordKind     string // "none", "match", "different-hash", "older-seed", "newer-seed", "unusable"
		adopt          string // "", "new", "seed", "bogus"
		nonEmptyData   bool
		schemaJSON     string
		sandboxProbe   func(sandboxPolicy) launcherchan.SandboxStatus
		runtimeCheck   func(string, string) launcherchan.RuntimeStatus
		wantRefusal    string // "" means allowed to start
		wantWarnSubstr string
		wantSeedNotice string
		wantTargetVer  string
		wantChanReq    bool
	}

	cases := []matrixCase{
		{
			name:          "pinned + no record + no ADOPT -> starts seed (best-effort sandbox available)",
			modeConf:      "pinned",
			seedVersion:   "0.60.0",
			recordKind:    "none",
			sandboxProbe:  okSandboxProbe,
			runtimeCheck:  okRuntimeCheck,
			wantTargetVer: "0.60.0",
			wantChanReq:   false,
		},
		{
			name:          "pinned + no record + sandbox unavailable -> starts seed best-effort",
			modeConf:      "pinned",
			seedVersion:   "0.60.0",
			recordKind:    "none",
			sandboxProbe:  unavailableSandboxProbe,
			runtimeCheck:  okRuntimeCheck,
			wantTargetVer: "0.60.0",
			wantChanReq:   false,
		},
		{
			name:           "pinned + no record + ADOPT=new -> ignores ADOPT with warning and starts seed",
			modeConf:       "pinned",
			seedVersion:    "0.60.0",
			recordKind:     "none",
			adopt:          "new",
			sandboxProbe:   okSandboxProbe,
			runtimeCheck:   okRuntimeCheck,
			wantWarnSubstr: "ignored in pinned mode",
			wantTargetVer:  "0.60.0",
		},
		{
			name:          "pinned + matching record + ABI 3 -> starts seed sandboxed",
			modeConf:      "pinned",
			seedVersion:   "0.60.0",
			recordKind:    "match",
			sandboxProbe:  okSandboxProbe,
			runtimeCheck:  okRuntimeCheck,
			wantTargetVer: "0.60.0",
			wantChanReq:   true,
		},
		{
			name:         "pinned + matching record + sandbox unavailable -> refuses",
			modeConf:     "pinned",
			seedVersion:  "0.60.0",
			recordKind:   "match",
			sandboxProbe: unavailableSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "sandbox-unavailable",
		},
		{
			name:         "pinned + matching record + ABI 2 -> refuses",
			modeConf:     "pinned",
			seedVersion:  "0.60.0",
			recordKind:   "match",
			sandboxProbe: abi2SandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "sandbox-unavailable",
		},
		{
			name:         "pinned + record with different binary hash -> refuses",
			modeConf:     "pinned",
			seedVersion:  "0.60.0",
			recordKind:   "different-hash",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "pinned-seed-mismatch",
		},
		{
			name:         "pinned + record with newer seed -> refuses",
			modeConf:     "pinned",
			seedVersion:  "0.61.0",
			recordKind:   "newer-seed",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "pinned-seed-mismatch",
		},
		{
			name:         "pinned + unusable record -> refuses",
			modeConf:     "pinned",
			seedVersion:  "0.60.0",
			recordKind:   "unusable",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "record-parse-error",
		},
		{
			name:         "managed + sandbox unavailable -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "new",
			sandboxProbe: unavailableSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "sandbox-unavailable",
		},
		{
			name:         "managed + sandbox ABI 2 -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "new",
			sandboxProbe: abi2SandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "sandbox-unavailable",
		},
		{
			name:         "managed + invalid runtime volume (noexec) -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "new",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: func(string, string) launcherchan.RuntimeStatus {
				return launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: false, Reason: "mounted noexec"}
			},
			wantRefusal: "runtime-volume-invalid",
		},
		{
			name:         "managed + no record + no ADOPT -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "adoption-required",
		},
		{
			name:         "managed + no record + invalid ADOPT -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "force",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "adoption-invalid",
		},
		{
			name:          "managed + no record + ADOPT=new + empty data dir -> adopts and starts",
			modeConf:      "managed",
			seedVersion:   "0.60.0",
			recordKind:    "none",
			adopt:         "new",
			sandboxProbe:  okSandboxProbe,
			runtimeCheck:  okRuntimeCheck,
			wantTargetVer: "0.60.0",
			wantChanReq:   true,
		},
		{
			name:         "managed + no record + ADOPT=new + non-empty data dir -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "new",
			nonEmptyData: true,
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "adoption-not-empty",
		},
		{
			name:          "managed + no record + ADOPT=seed + schema opens without migration -> adopts and starts",
			modeConf:      "managed",
			seedVersion:   "0.60.0",
			recordKind:    "none",
			adopt:         "seed",
			nonEmptyData:  true,
			schemaJSON:    `{"binary":{"schemaVersion":18,"compatibleFrom":18},"database":{"schemaVersion":18,"compatibleFrom":18},"opens":true,"needsUpgrade":false}`,
			sandboxProbe:  okSandboxProbe,
			runtimeCheck:  okRuntimeCheck,
			wantTargetVer: "0.60.0",
			wantChanReq:   true,
		},
		{
			name:         "managed + no record + ADOPT=seed + needsUpgrade=true -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "seed",
			nonEmptyData: true,
			schemaJSON:   `{"binary":{"schemaVersion":18,"compatibleFrom":18},"database":{"schemaVersion":17,"compatibleFrom":17},"opens":false,"needsUpgrade":true}`,
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "adoption-schema-upgrade-needed",
		},
		{
			name:         "managed + no record + ADOPT=seed + opens=false -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "seed",
			nonEmptyData: true,
			schemaJSON:   `{"binary":{"schemaVersion":18,"compatibleFrom":18},"database":{"schemaVersion":19,"compatibleFrom":19},"opens":false,"needsUpgrade":false}`,
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "adoption-schema-incompatible",
		},
		{
			name:         "managed + no record + ADOPT=seed + no database -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			adopt:        "seed",
			schemaJSON:   `{"binary":{"schemaVersion":18,"compatibleFrom":18},"database":null,"opens":true,"needsUpgrade":false}`,
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "adoption-no-database",
		},
		{
			name:          "managed + usable record + no ADOPT -> starts current from runtime",
			modeConf:      "managed",
			seedVersion:   "0.60.0",
			recordKind:    "match",
			sandboxProbe:  okSandboxProbe,
			runtimeCheck:  okRuntimeCheck,
			wantTargetVer: "0.60.0",
			wantChanReq:   true,
		},
		{
			name:           "managed + usable record + ADOPT=new -> ignores ADOPT with warning and starts",
			modeConf:       "managed",
			seedVersion:    "0.60.0",
			recordKind:     "match",
			adopt:          "new",
			sandboxProbe:   okSandboxProbe,
			runtimeCheck:   okRuntimeCheck,
			wantWarnSubstr: "ignored because a record already exists",
			wantTargetVer:  "0.60.0",
			wantChanReq:    true,
		},
		{
			name:           "managed + usable record + newer seed -> reports newer seed and runs current",
			modeConf:       "managed",
			seedVersion:    "0.61.0",
			recordKind:     "newer-seed",
			sandboxProbe:   okSandboxProbe,
			runtimeCheck:   okRuntimeCheck,
			wantSeedNotice: "newer than recorded current",
			wantTargetVer:  "0.60.0",
			wantChanReq:    true,
		},
		{
			name:           "managed + usable record + older seed -> ignores older seed and runs current",
			modeConf:       "managed",
			seedVersion:    "0.60.0",
			recordKind:     "older-seed",
			sandboxProbe:   okSandboxProbe,
			runtimeCheck:   okRuntimeCheck,
			wantSeedNotice: "older than recorded current",
			wantTargetVer:  "0.61.0",
			wantChanReq:    true,
		},
		{
			name:         "managed + unusable record -> refuses",
			modeConf:     "managed",
			seedVersion:  "0.60.0",
			recordKind:   "unusable",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "record-parse-error",
		},
		{
			name:         "garbage mode -> refuses",
			modeConf:     "bogus",
			seedVersion:  "0.60.0",
			recordKind:   "none",
			sandboxProbe: okSandboxProbe,
			runtimeCheck: okRuntimeCheck,
			wantRefusal:  "invalid-mode",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeSeedFixture(t, tc.seedVersion, true, schemaBin, schemaBin)
			if tc.modeConf != "" {
				if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = "+tc.modeConf+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.nonEmptyData {
				if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db"), []byte("db"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			switch tc.recordKind {
			case "none":
			case "match":
				makeAdoptedRecord(t, fx)
			case "different-hash":
				otherFx := makeSeedFixture(t, tc.seedVersion, true, []byte("other-d"), []byte("other-c"))
				otherFx.paths.RuntimeDir = fx.paths.RuntimeDir
				makeAdoptedRecord(t, otherFx)
			case "newer-seed":
				// Record holds 0.60.0 while image seed is 0.61.0.
				oldFx := makeSeedFixture(t, "0.60.0", true, schemaBin, schemaBin)
				oldFx.paths.RuntimeDir = fx.paths.RuntimeDir
				makeAdoptedRecord(t, oldFx)
			case "older-seed":
				// Record holds 0.61.0 while image seed is 0.60.0.
				newFx := makeSeedFixture(t, "0.61.0", true, schemaBin, schemaBin)
				newFx.paths.RuntimeDir = fx.paths.RuntimeDir
				makeAdoptedRecord(t, newFx)
			case "unusable":
				if err := os.WriteFile(filepath.Join(fx.paths.RuntimeDir, RecordFile), []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			if tc.schemaJSON != "" {
				t.Setenv("TEST_SCHEMA_JSON", tc.schemaJSON)
			}

			p := fx.paths
			p.ProbeLandlock = tc.sandboxProbe
			p.CheckRuntimeVolume = tc.runtimeCheck
			p.Env = func(k string) string {
				if k == envReleasesAdopt {
					return tc.adopt
				}
				return os.Getenv(k)
			}

			dh, err := openDataDir(p.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			defer dh.Close()

			dec := evaluateStart(p, p.ConfPath, dh, newLogger(io.Discard))
			defer dec.closeFiles()

			if tc.wantRefusal != "" {
				if dec.refusal == nil {
					t.Fatalf("expected refusal %q, got start target %+v", tc.wantRefusal, dec.target)
				}
				if dec.refusal.Code != tc.wantRefusal {
					t.Fatalf("got refusal code %q (%s), want %q", dec.refusal.Code, dec.refusal.Reason, tc.wantRefusal)
				}
				return
			}
			if dec.refusal != nil {
				t.Fatalf("unexpected refusal: %+v", dec.refusal)
			}
			if dec.target == nil || dec.target.version != tc.wantTargetVer {
				t.Fatalf("target=%+v, want version %q", dec.target, tc.wantTargetVer)
			}
			if dec.channelRequired != tc.wantChanReq {
				t.Fatalf("channelRequired=%v, want %v", dec.channelRequired, tc.wantChanReq)
			}
			if tc.wantWarnSubstr != "" {
				joined := strings.Join(dec.warnings, "; ")
				if !strings.Contains(joined, tc.wantWarnSubstr) {
					t.Fatalf("warnings %q missing %q", joined, tc.wantWarnSubstr)
				}
			}
			if tc.wantSeedNotice != "" && !strings.Contains(dec.seedNotice, tc.wantSeedNotice) {
				t.Fatalf("seedNotice %q missing %q", dec.seedNotice, tc.wantSeedNotice)
			}
		})
	}
}

// buildSandboxProbeChild compiles a small Go binary that runs inside the
// Landlock sandbox and tests every allowed/denied filesystem operation.
func buildSandboxProbeChild(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type probeResult struct {
	NoNewPrivs       int  ` + "`json:\"noNewPrivs\"`" + `
	Dumpable         int  ` + "`json:\"dumpable\"`" + `
	DataWriteOK      bool ` + "`json:\"dataWriteOk\"`" + `
	DataTruncateOK   bool ` + "`json:\"dataTruncateOk\"`" + `
	DataRenameOK     bool ` + "`json:\"dataRenameOk\"`" + `
	DataUnlinkOK     bool ` + "`json:\"dataUnlinkOk\"`" + `
	RuntimeReadOK    bool ` + "`json:\"runtimeReadOk\"`" + `
	RuntimeWriteErr  string ` + "`json:\"runtimeWriteErr\"`" + `
	RuntimeTruncErr  string ` + "`json:\"runtimeTruncErr\"`" + `
	RuntimeRenameErr string ` + "`json:\"runtimeRenameErr\"`" + `
	RuntimeUnlinkErr string ` + "`json:\"runtimeUnlinkErr\"`" + `
	OptWriteErr      string ` + "`json:\"optWriteErr\"`" + `
	OptTruncErr      string ` + "`json:\"optTruncErr\"`" + `
	OptRenameErr     string ` + "`json:\"optRenameErr\"`" + `
	OptUnlinkErr     string ` + "`json:\"optUnlinkErr\"`" + `
	OutsideOpenErr   string ` + "`json:\"outsideOpenErr\"`" + `
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func main() {
	dataDir := os.Getenv("PROBE_DATA_DIR")
	runtimeDir := os.Getenv("PROBE_RUNTIME_DIR")
	optDir := os.Getenv("PROBE_OPT_DIR")
	outsideFile := os.Getenv("PROBE_OUTSIDE_FILE")

	var r probeResult
	if v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err == nil {
		r.NoNewPrivs = v
	}
	if v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err == nil {
		r.Dumpable = v
	}

	// DataDir: full read/write/truncate/rename/unlink must succeed.
	df1 := filepath.Join(dataDir, "probe.txt")
	df2 := filepath.Join(dataDir, "probe-renamed.txt")
	if os.WriteFile(df1, []byte("hello world"), 0o600) == nil {
		r.DataWriteOK = true
	}
	if os.Truncate(df1, 5) == nil {
		r.DataTruncateOK = true
	}
	if os.Rename(df1, df2) == nil {
		r.DataRenameOK = true
	}
	if os.Remove(df2) == nil {
		r.DataUnlinkOK = true
	}

	// RuntimeDir: read allowed, write/truncate/rename/unlink MUST fail.
	rtFile := filepath.Join(runtimeDir, "existing.txt")
	if _, err := os.ReadFile(rtFile); err == nil {
		r.RuntimeReadOK = true
	}
	r.RuntimeWriteErr = errStr(os.WriteFile(filepath.Join(runtimeDir, "evil.txt"), []byte("x"), 0o600))
	r.RuntimeTruncErr = errStr(os.Truncate(rtFile, 0))
	r.RuntimeRenameErr = errStr(os.Rename(rtFile, filepath.Join(runtimeDir, "moved.txt")))
	r.RuntimeUnlinkErr = errStr(os.Remove(rtFile))

	// OptDir: write/truncate/rename/unlink MUST fail.
	optFile := filepath.Join(optDir, "existing.txt")
	r.OptWriteErr = errStr(os.WriteFile(filepath.Join(optDir, "evil.txt"), []byte("x"), 0o600))
	r.OptTruncErr = errStr(os.Truncate(optFile, 0))
	r.OptRenameErr = errStr(os.Rename(optFile, filepath.Join(optDir, "moved.txt")))
	r.OptUnlinkErr = errStr(os.Remove(optFile))

	// Outside ruleset: open MUST fail.
	_, err := os.ReadFile(outsideFile)
	r.OutsideOpenErr = errStr(err)

	b, _ := json.Marshal(r)
	fmt.Println(string(b))
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(srcDir, "sandboxprobe")
	// Build inside the repo module so golang.org/x/sys/unix resolves cleanly.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", binPath, filepath.Join(srcDir, "main.go"))
	cmd.Dir = wd
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building sandbox probe child: %v\n%s", err, out)
	}
	b, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLandlockSandboxEnforcement(t *testing.T) {
	abi, err := queryLandlockABI()
	if err != nil || abi < requiredLandlockABI {
		t.Fatalf("host kernel must support Landlock ABI >= %d for sandbox enforcement test (got abi=%d err=%v)", requiredLandlockABI, abi, err)
	}

	probeBin := buildSandboxProbeChild(t)
	fx := makeSeedFixture(t, "0.60.0", true, probeBin, probeBin)

	outsideDir := shortTempDir(t)
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.paths.RuntimeDir, "existing.txt"), []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.paths.OptDir, "existing.txt"), []byte("keep-opt"), 0o600); err != nil {
		t.Fatal(err)
	}

	seed, err := verifySeed(fx.paths, "varlatchd")
	if err != nil {
		t.Fatalf("verifySeed: %v", err)
	}
	defer seed.file.Close()

	policy := fx.paths.sandboxPolicy(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	env := append(os.Environ(),
		"PROBE_DATA_DIR="+fx.paths.DataDir,
		"PROBE_RUNTIME_DIR="+fx.paths.RuntimeDir,
		"PROBE_OPT_DIR="+fx.paths.OptDir,
		"PROBE_OUTSIDE_FILE="+outsideFile,
	)
	stdout, stderr, code, err := runSandboxedCommand(ctx, fx.paths, seed.file, []string{"/opt/varlatch/varlatchd"}, env, policy, 64<<10)
	if err != nil || code != 0 {
		t.Fatalf("runSandboxedCommand: code=%d err=%v stdout=%q stderr=%q", code, err, string(stdout), string(stderr))
	}

	var res struct {
		NoNewPrivs       int    `json:"noNewPrivs"`
		Dumpable         int    `json:"dumpable"`
		DataWriteOK      bool   `json:"dataWriteOk"`
		DataTruncateOK   bool   `json:"dataTruncateOk"`
		DataRenameOK     bool   `json:"dataRenameOk"`
		DataUnlinkOK     bool   `json:"dataUnlinkOk"`
		RuntimeReadOK    bool   `json:"runtimeReadOk"`
		RuntimeWriteErr  string `json:"runtimeWriteErr"`
		RuntimeTruncErr  string `json:"runtimeTruncErr"`
		RuntimeRenameErr string `json:"runtimeRenameErr"`
		RuntimeUnlinkErr string `json:"runtimeUnlinkErr"`
		OptWriteErr      string `json:"optWriteErr"`
		OptTruncErr      string `json:"optTruncErr"`
		OptRenameErr     string `json:"optRenameErr"`
		OptUnlinkErr     string `json:"optUnlinkErr"`
		OutsideOpenErr   string `json:"outsideOpenErr"`
	}
	if err := json.Unmarshal(stdout, &res); err != nil {
		t.Fatalf("parsing probe output %q: %v", string(stdout), err)
	}
	if res.NoNewPrivs != 1 {
		t.Errorf("expected NoNewPrivs=1 after Landlock stub exec, got %+v", res)
	}
	if !res.DataWriteOK || !res.DataTruncateOK || !res.DataRenameOK || !res.DataUnlinkOK {
		t.Errorf("expected full dataDir RW ops to succeed: %+v", res)
	}
	if !res.RuntimeReadOK {
		t.Errorf("expected runtimeDir read to succeed")
	}
	for name, errStr := range map[string]string{
		"runtime write":    res.RuntimeWriteErr,
		"runtime truncate": res.RuntimeTruncErr,
		"runtime rename":   res.RuntimeRenameErr,
		"runtime unlink":   res.RuntimeUnlinkErr,
		"opt write":        res.OptWriteErr,
		"opt truncate":     res.OptTruncErr,
		"opt rename":       res.OptRenameErr,
		"opt unlink":       res.OptUnlinkErr,
		"outside open":     res.OutsideOpenErr,
	} {
		if errStr == "" {
			t.Errorf("sandbox FAILED to deny %s", name)
		}
	}

	// Verify refusal path when Landlock is injected as unavailable in managed mode.
	t.Run("managed refuses when Landlock probe reports unavailable", func(t *testing.T) {
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		p := fx.paths
		p.ProbeLandlock = unavailableSandboxProbe
		p.CheckRuntimeVolume = okRuntimeCheck
		p.ExitOnRefusal = true

		var out, errBuf bytes.Buffer
		code := run([]string{"/opt/varlatch/launcher", "serve"}, p, &out, &errBuf)
		if code != exitConfig {
			t.Fatalf("managed without Landlock: exit %d, want %d (stderr=%q)", code, exitConfig, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Landlock ABI 3") {
			t.Fatalf("stderr did not explain Landlock ABI 3 requirement: %q", errBuf.String())
		}
		// launcher-status.json must be written and report the refusal.
		st, err := launcherchan.ReadStatusFile(p.DataDir)
		if err != nil || st == nil {
			t.Fatalf("launcher-status.json: st=%+v err=%v", st, err)
		}
		if st.Refusal == nil || st.Refusal.Code != "sandbox-unavailable" || st.Sandbox.Active {
			t.Fatalf("unexpected launcher-status.json: %+v", st)
		}
	})
}

// buildChannelChild compiles a small Go binary that speaks launcher protocol v1
// (or intentionally violates it according to FAKE_CHAN_MODE).
func buildChannelChild(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

func main() {
	mode := os.Getenv("FAKE_CHAN_MODE")
	if mode == "silent" {
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}
	fdStr := os.Getenv(launcherchan.EnvFD)
	fd, err := strconv.Atoi(fdStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad fd %q: %v\n", fdStr, err)
		os.Exit(2)
	}
	f := os.NewFile(uintptr(fd), "chan")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FileConn: %v\n", err)
		os.Exit(3)
	}
	defer conn.Close()

	if mode == "bad-version" {
		payload := []byte(` + "`{\"v\":99,\"type\":\"ready\",\"ready\":{\"version\":\"0.60.0\",\"serving\":true,\"healthy\":true}}`" + `)
		frame := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
		copy(frame[4:], payload)
		_, _ = conn.Write(frame)
		time.Sleep(5 * time.Second)
		os.Exit(0)
	}

	ver := os.Getenv("FAKE_CHAN_VERSION")
	if ver == "" {
		ver = "0.60.0"
	}
	if err := launcherchan.WriteMessage(conn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready: &launcherchan.ReadyReport{
			Version:       ver,
			SchemaVersion: 18,
			Serving:       true,
			Healthy:       true,
			Checks:        launcherchan.ReadyChecks{Schema: true, RootKEK: true, Installation: true},
		},
	}); err != nil {
		fmt.Fprintf(os.Stderr, "write ready: %v\n", err)
		os.Exit(4)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		os.Exit(0)
	}()

	for {
		msg, err := launcherchan.ReadMessage(conn)
		if err != nil {
			os.Exit(0)
		}
		switch msg.Type {
		case launcherchan.TypeOpen:
			if p := os.Getenv("FAKE_OPEN_FILE"); p != "" {
				_ = os.WriteFile(p, []byte("opened"), 0o600)
			}
		case launcherchan.TypeHealthReq:
			_ = launcherchan.WriteMessage(conn, launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeHealthResp,
				Health: &launcherchan.HealthCheck{
					Healthy:       true,
					Serving:       true,
					Version:       ver,
					SchemaVersion: 18,
					Checks:        launcherchan.ReadyChecks{Schema: true, RootKEK: true, Installation: true},
					Detail:        "channel-ok",
				},
			})
		case launcherchan.TypeStop:
			if p := os.Getenv("FAKE_STOP_FILE"); p != "" {
				_ = os.WriteFile(p, []byte("channel-stop"), 0o600)
			}
			_ = launcherchan.WriteMessage(conn, launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeStopAck,
			})
			os.Exit(0)
		}
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(srcDir, "chanchild")
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", binPath, filepath.Join(srcDir, "main.go"))
	cmd.Dir = wd
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building channel child: %v\n%s", err, out)
	}
	b, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestManagedChannelSupervisionAndStatus(t *testing.T) {
	chanBin := buildChannelChild(t)

	t.Run("managed ADOPT=new -> channel ready/open/health -> launcher status -> channel stop", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", true, chanBin, chanBin)
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		openFile := filepath.Join(fx.paths.DataDir, "opened")
		stopFile := filepath.Join(fx.paths.DataDir, "stopped")

		p := fx.paths.withDefaults(fx.paths.ConfPath)
		p.CheckRuntimeVolume = okRuntimeCheck
		p.HealthPollInterval = 100 * time.Millisecond
		p.ChannelStartTimeout = 5 * time.Second
		p.Env = func(k string) string {
			if k == envReleasesAdopt {
				return "new"
			}
			return os.Getenv(k)
		}
		t.Setenv("FAKE_OPEN_FILE", openFile)
		t.Setenv("FAKE_STOP_FILE", stopFile)
		t.Setenv("FAKE_CHAN_VERSION", "0.60.0")

		// Run serve in a goroutine (using our own signal channel via real process or directly).
		// Wait: runServe installs signal.Notify on SIGTERM; to avoid signalling the test
		// process itself, drive superviseChild / evaluateStart cleanly AND verify full
		// health+status+channel-stop lifecycle!
		dh, err := openDataDir(p.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer dh.Close()

		logBuf := &bytes.Buffer{}
		log := newLogger(logBuf)
		dec := evaluateStart(p, p.ConfPath, dh, log)
		if dec.refusal != nil {
			t.Fatalf("evaluateStart refused: %+v", dec.refusal)
		}

		// Record must have been written durably.
		rec, rerr := readRecord(p.RuntimeDir, "0.1.0")
		if rerr != nil || rec == nil || rec.Current.Version != "0.60.0" {
			t.Fatalf("record after ADOPT=new: rec=%+v err=%v", rec, rerr)
		}

		hs, err := startHealthServer(p, HealthReport{
			Healthy:         false,
			State:           "starting",
			LauncherVersion: p.LauncherVersion,
			Mode:            dec.mode,
			Signed:          true,
			SeedVersion:     "0.60.0",
			Sandbox:         dec.sandbox,
			Runtime:         dec.runtime,
			Record:          dec.recordSummary,
			Child:           launcherchan.ChildStatus{State: "starting", Version: "0.60.0"},
		}, dh)
		if err != nil {
			t.Fatal(err)
		}
		defer hs.Close()

		done := make(chan struct {
			code int
			err  error
		}, 1)
		childPIDCh := make(chan int, 1)
		healthSeen := make(chan struct{}, 1)

		go func() {
			code, err := superviseChild(superviseOpts{
				Paths:               p,
				BinaryFile:          dec.target.file,
				Argv:                []string{"/opt/varlatch/varlatchd", "serve"},
				Env:                 os.Environ(),
				Sandbox:             p.sandboxPolicy(true),
				UseSandboxStub:      true,
				UseChannel:          true,
				RequireChannel:      true,
				ExpectedVersion:     "0.60.0",
				ChannelStartTimeout: 5 * time.Second,
				HealthPollInterval:  100 * time.Millisecond,
				StopGrace:           2 * time.Second,
				Log:                 log,
				OnSandboxConfirmed: func(c sandboxConfirm) {
					hs.Update(func(r *HealthReport) {
						r.Sandbox.Active = c.Active
						if c.ABI > 0 {
							r.Sandbox.ABI = c.ABI
						}
						r.Sandbox.Available = c.Active
						r.Sandbox.Reason = c.Error
					})
				},
				OnStarted: func(pid int) {
					hs.Update(func(r *HealthReport) {
						r.PID = pid
						r.Child.PID = pid
					})
					childPIDCh <- pid
				},
				OnChannelReady: func(rep launcherchan.ReadyReport) {
					hs.Update(func(r *HealthReport) {
						r.Healthy = rep.Healthy
						r.State = "serving"
						r.Child.State = "serving"
						r.Child.Version = rep.Version
						r.Child.SchemaVersion = rep.SchemaVersion
						r.Child.ChannelActive = true
						r.Child.Healthy = rep.Healthy
					})
				},
				OnChannelHealth: func(hc launcherchan.HealthCheck, herr error) {
					hs.Update(func(r *HealthReport) {
						r.Healthy = herr == nil && hc.Healthy
						r.Child.Healthy = r.Healthy
						r.Child.HealthDetail = hc.Detail
					})
					select {
					case healthSeen <- struct{}{}:
					default:
					}
				},
			})
			done <- struct {
				code int
				err  error
			}{code, err}
		}()

		waitForFile(t, openFile, 5*time.Second)
		select {
		case <-healthSeen:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for channel health check")
		}

		// Verify `launcher health` exits 0 and `launcher status` reports full state.
		var hOut, hErr bytes.Buffer
		if code := run([]string{"launcher", "health"}, p, &hOut, &hErr); code != exitOK {
			t.Fatalf("launcher health: exit %d out=%q err=%q", code, hOut.String(), hErr.String())
		}
		var sOut, sErr bytes.Buffer
		if code := run([]string{"launcher", "status"}, p, &sOut, &sErr); code != exitOK {
			t.Fatalf("launcher status: exit %d out=%q err=%q", code, sOut.String(), sErr.String())
		}
		statusText := sOut.String()
		for _, want := range []string{"managed", "Landlock ABI", "current=0.60.0", "channel v1", "channel-ok"} {
			if !strings.Contains(statusText, want) {
				t.Errorf("launcher status text missing %q:\n%s", want, statusText)
			}
		}

		// launcher-status.json written in dataDir matches.
		stFile, err := launcherchan.ReadStatusFile(p.DataDir)
		if err != nil || stFile == nil || !stFile.Healthy || !stFile.Child.ChannelActive {
			t.Fatalf("launcher-status.json: st=%+v err=%v", stFile, err)
		}

		// Cleanly stop child via SIGTERM to launcher's child? Send SIGTERM to self?
		// Wait: send SIGTERM directly to child pid would bypass launcher's stop;
		// verify channel stop via subprocess in the next subtest, and stop child here.
		pid := <-childPIDCh
		_ = syscall.Kill(pid, syscall.SIGTERM)
		res := <-done
		if res.err != nil {
			t.Fatalf("superviseChild: err=%v", res.err)
		}
	})

	t.Run("managed refuses child that does not speak protocol v1", func(t *testing.T) {
		for _, badMode := range []string{"silent", "bad-version"} {
			t.Run(badMode, func(t *testing.T) {
				fx := makeSeedFixture(t, "0.60.0", true, chanBin, chanBin)
				seed, err := verifySeed(fx.paths, "varlatchd")
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("FAKE_CHAN_MODE", badMode)
				code, err := superviseChild(superviseOpts{
					Paths:               fx.paths,
					BinaryFile:          seed.file,
					Argv:                []string{"/opt/varlatch/varlatchd", "serve"},
					Env:                 os.Environ(),
					Sandbox:             fx.paths.sandboxPolicy(true),
					UseSandboxStub:      true,
					UseChannel:          true,
					RequireChannel:      true,
					ExpectedVersion:     "0.60.0",
					ChannelStartTimeout: 400 * time.Millisecond,
					StopGrace:           300 * time.Millisecond,
					Log:                 newLogger(io.Discard),
				})
				var ce *channelFailureError
				if !errors.As(err, &ce) || code != exitConfig {
					t.Fatalf("mode %s: got code=%d err=%v, want channelFailureError + exitConfig", badMode, code, err)
				}
			})
		}
	})
}

func TestShimRunsCurrentFromRuntimeInManagedMode(t *testing.T) {
	fakeBin := buildFakeChild(t)
	fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
	makeAdoptedRecord(t, fx)
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Replace seed binary bytes so if shim mistakenly ran seed instead of
	// runtime/releases/0.60.0, it would fail verification!
	seedBin := filepath.Join(fx.paths.SeedDir, "varlatchd")
	_ = os.Chmod(seedBin, 0o644)
	if err := os.WriteFile(seedBin, []byte("broken-seed"), 0o555); err != nil {
		t.Fatal(err)
	}

	cmd := startHelper(t, fx, []string{"/opt/varlatch/varlatchd", "admin", "status"},
		"FAKE_CHILD_MODE=echo-args",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("managed shim failed: %v\n%s", err, string(out))
	}
	if got := strings.TrimSpace(string(out)); got != "/opt/varlatch/varlatchd admin status" {
		t.Fatalf("managed shim output = %q, want %q", got, "/opt/varlatch/varlatchd admin status")
	}
}

// --- Round 1 review regression tests (S1, S2, S3, S5, S7, SSL_CERT_FILE) ---

func TestPinnedRecordRejectsNonSeparateMount(t *testing.T) {
	fakeBin := buildFakeChild(t)
	cases := []struct {
		name string
		rt   launcherchan.RuntimeStatus
	}{
		{
			name: "shared filesystem with data",
			rt:   launcherchan.RuntimeStatus{Mounted: true, Separate: false, Writable: true, Executable: true, Reason: "same filesystem as data"},
		},
		{
			name: "not writable",
			rt:   launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: false, Executable: true, Reason: "mounted read-only"},
		},
		{
			name: "mounted noexec",
			rt:   launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: false, Reason: "mounted noexec"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
			makeAdoptedRecord(t, fx)
			p := fx.paths
			p.ProbeLandlock = okSandboxProbe
			p.CheckRuntimeVolume = func(string, string) launcherchan.RuntimeStatus { return tc.rt }
			if err := os.WriteFile(p.ConfPath, []byte("releases = pinned\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			dec := evaluateStart(p, p.ConfPath, nil, newLogger(io.Discard))
			defer dec.closeFiles()
			if dec.target != nil {
				t.Fatalf("pinned record accepted with invalid runtime volume %+v", tc.rt)
			}
			if dec.refusal == nil || dec.refusal.Code != "runtime-volume-invalid" {
				t.Fatalf("refusal = %+v, want runtime-volume-invalid", dec.refusal)
			}
		})
	}
}

func TestSlowPinnedChildCanFinishHandshake(t *testing.T) {
	parentConn, childConn := net.Pipe()
	defer parentConn.Close()
	defer childConn.Close()

	fallback := make(chan string, 1)
	readySeen := make(chan launcherchan.ReadyReport, 1)
	stopReq := make(chan struct{})
	failCh := make(chan error, 1)
	done := make(chan struct{})
	var writeMu sync.Mutex

	go drivePrivateChannel(parentConn, &writeMu, superviseOpts{
		RequireChannel:      false,
		ChannelStartTimeout: 20 * time.Millisecond,
		HealthPollInterval:  50 * time.Millisecond,
		HealthReplyTimeout:  500 * time.Millisecond,
		OnChannelFallback: func(reason string) {
			select {
			case fallback <- reason:
			default:
			}
		},
		OnChannelReady: func(rep launcherchan.ReadyReport) {
			select {
			case readySeen <- rep:
			default:
			}
		},
	}, stopReq, failCh, done)
	defer func() {
		close(stopReq)
		_ = parentConn.Close()
		<-done
	}()

	select {
	case <-fallback:
	case <-time.After(2 * time.Second):
		t.Fatal("expected initial liveness fallback before slow child sent ready")
	}

	// Child finishes its slow startup (e.g. rollback-safe schema upgrade) and
	// sends ready after the initial 20 ms fallback fired.
	_ = childConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready: &launcherchan.ReadyReport{
			Version:       "0.60.0",
			SchemaVersion: 18,
			Serving:       true,
			Healthy:       true,
		},
	}); err != nil {
		t.Fatalf("writing late ready: %v", err)
	}

	_ = childConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	msg, err := launcherchan.ReadMessage(childConn)
	if err != nil {
		t.Fatalf("slow pinned child never received open after late ready: %v", err)
	}
	if msg.Type != launcherchan.TypeOpen {
		t.Fatalf("got %q after late ready, want %q", msg.Type, launcherchan.TypeOpen)
	}

	select {
	case rep := <-readySeen:
		if rep.Version != "0.60.0" {
			t.Fatalf("OnChannelReady version = %q, want 0.60.0", rep.Version)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnChannelReady did not fire for late ready")
	}
}

func TestUnexpectedHealthReplyInvalidatesHealth(t *testing.T) {
	parentConn, childConn := net.Pipe()
	defer parentConn.Close()
	defer childConn.Close()

	healthCh := make(chan launcherchan.HealthCheck, 4)
	stopReq := make(chan struct{})
	failCh := make(chan error, 1)
	done := make(chan struct{})
	var writeMu sync.Mutex

	go drivePrivateChannel(parentConn, &writeMu, superviseOpts{
		RequireChannel:      true,
		ChannelStartTimeout: time.Second,
		HealthPollInterval:  20 * time.Millisecond,
		HealthReplyTimeout:  500 * time.Millisecond,
		OnChannelHealth: func(hc launcherchan.HealthCheck, err error) {
			if err != nil {
				hc.Healthy = false
			}
			select {
			case healthCh <- hc:
			default:
			}
		},
	}, stopReq, failCh, done)
	defer func() {
		close(stopReq)
		_ = parentConn.Close()
		<-done
	}()

	_ = childConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready:           &launcherchan.ReadyReport{Version: "0.60.0", Serving: true, Healthy: true},
	}); err != nil {
		t.Fatal(err)
	}
	msg, err := launcherchan.ReadMessage(childConn)
	if err != nil || msg.Type != launcherchan.TypeOpen {
		t.Fatalf("expected open, got msg=%+v err=%v", msg, err)
	}
	msg, err = launcherchan.ReadMessage(childConn)
	if err != nil || msg.Type != launcherchan.TypeHealthReq {
		t.Fatalf("expected health_req, got msg=%+v err=%v", msg, err)
	}
	// Answer health_req with a valid v1 frame of the wrong type.
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeStopAck,
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case hc := <-healthCh:
		if hc.Healthy {
			t.Fatalf("wrong health reply type left health true: %+v", hc)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wrong health reply type did not invalidate health")
	}
}

func TestLateHealthReplyRecoversPolling(t *testing.T) {
	parentConn, childConn := net.Pipe()
	defer parentConn.Close()
	defer childConn.Close()

	healthCh := make(chan launcherchan.HealthCheck, 8)
	stopReq := make(chan struct{})
	failCh := make(chan error, 1)
	done := make(chan struct{})
	var writeMu sync.Mutex

	go drivePrivateChannel(parentConn, &writeMu, superviseOpts{
		RequireChannel:      true,
		ChannelStartTimeout: time.Second,
		HealthPollInterval:  20 * time.Millisecond,
		HealthReplyTimeout:  40 * time.Millisecond,
		OnChannelHealth: func(hc launcherchan.HealthCheck, err error) {
			if err != nil {
				hc.Healthy = false
			}
			select {
			case healthCh <- hc:
			default:
			}
		},
	}, stopReq, failCh, done)
	defer func() {
		close(stopReq)
		_ = parentConn.Close()
		<-done
	}()

	_ = childConn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready:           &launcherchan.ReadyReport{Version: "0.60.0", Serving: true, Healthy: true},
	}); err != nil {
		t.Fatal(err)
	}
	if msg, err := launcherchan.ReadMessage(childConn); err != nil || msg.Type != launcherchan.TypeOpen {
		t.Fatalf("expected open, got %+v %v", msg, err)
	}

	// Poll 1: receive health_req, hold reply past HealthReplyTimeout (40ms).
	if msg, err := launcherchan.ReadMessage(childConn); err != nil || msg.Type != launcherchan.TypeHealthReq {
		t.Fatalf("expected first health_req, got %+v %v", msg, err)
	}
	select {
	case hc := <-healthCh:
		if hc.Healthy {
			t.Fatalf("expected timeout to report unhealthy, got %+v", hc)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for health timeout callback")
	}

	// Send the late reply for Poll 1: frame boundaries must remain intact and
	// health must recover to true.
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeHealthResp,
		Health:          &launcherchan.HealthCheck{Healthy: true, Serving: true, Version: "0.60.0", Detail: "recovered-late"},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case hc := <-healthCh:
		if !hc.Healthy || hc.Detail != "recovered-late" {
			t.Fatalf("expected late reply recovery, got %+v", hc)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for late reply to be accepted")
	}

	// Poll 2 must still be sent after recovery (polling did not stop permanently).
	if msg, err := launcherchan.ReadMessage(childConn); err != nil || msg.Type != launcherchan.TypeHealthReq {
		t.Fatalf("expected second health_req after late reply recovery, got %+v %v", msg, err)
	}
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeHealthResp,
		Health:          &launcherchan.HealthCheck{Healthy: true, Serving: true, Version: "0.60.0", Detail: "poll-2-ok"},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case hc := <-healthCh:
		if !hc.Healthy || hc.Detail != "poll-2-ok" {
			t.Fatalf("expected poll-2-ok, got %+v", hc)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for poll-2-ok")
	}

	select {
	case err := <-failCh:
		t.Fatalf("unexpected fatal channel failure during recoverable late reply: %v", err)
	default:
	}
}

func TestBrokenHealthChannelTerminatesChild(t *testing.T) {
	parentConn, childConn := net.Pipe()
	defer parentConn.Close()
	defer childConn.Close()

	healthCh := make(chan launcherchan.HealthCheck, 4)
	stopReq := make(chan struct{})
	failCh := make(chan error, 1)
	done := make(chan struct{})
	var writeMu sync.Mutex

	go drivePrivateChannel(parentConn, &writeMu, superviseOpts{
		RequireChannel:      true,
		ChannelStartTimeout: time.Second,
		HealthPollInterval:  20 * time.Millisecond,
		HealthReplyTimeout:  500 * time.Millisecond,
		OnChannelHealth: func(hc launcherchan.HealthCheck, err error) {
			if err != nil {
				hc.Healthy = false
			}
			select {
			case healthCh <- hc:
			default:
			}
		},
	}, stopReq, failCh, done)
	defer func() {
		close(stopReq)
		_ = parentConn.Close()
		<-done
	}()

	_ = childConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := launcherchan.WriteMessage(childConn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready:           &launcherchan.ReadyReport{Version: "0.60.0", Serving: true, Healthy: true},
	}); err != nil {
		t.Fatal(err)
	}
	if msg, err := launcherchan.ReadMessage(childConn); err != nil || msg.Type != launcherchan.TypeOpen {
		t.Fatalf("expected open, got %+v %v", msg, err)
	}
	if msg, err := launcherchan.ReadMessage(childConn); err != nil || msg.Type != launcherchan.TypeHealthReq {
		t.Fatalf("expected health_req, got %+v %v", msg, err)
	}

	// Corrupt the framing with an invalid JSON payload so frame recovery is impossible.
	if _, err := childConn.Write([]byte{0, 0, 0, 4, '{', 'b', 'a', 'd'}); err != nil {
		t.Fatal(err)
	}

	select {
	case hc := <-healthCh:
		if hc.Healthy {
			t.Fatalf("corrupt frame left health true: %+v", hc)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("corrupt frame did not mark health failed")
	}

	select {
	case err := <-failCh:
		var broken *channelBrokenError
		if !errors.As(err, &broken) {
			t.Fatalf("got failCh err %T (%v), want *channelBrokenError", err, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("corrupt frame did not signal child termination via failCh")
	}
}

func TestSandboxRestrictSelfFailureRefusesWithoutClaimingActive(t *testing.T) {
	// Write a marker file inside DataDir if the child binary ever executes — it must not.
	fakeBin := buildFakeChild(t)
	fx := makeSeedFixture(t, "0.60.0", true, fakeBin, fakeBin)
	makeAdoptedRecord(t, fx)
	childRan := filepath.Join(fx.paths.DataDir, "child-ran")

	p := fx.paths
	p.ProbeLandlock = okSandboxProbe // Probe succeeds (e.g. seccomp allows create_ruleset)
	p.CheckRuntimeVolume = okRuntimeCheck
	p.ExitOnRefusal = true
	if err := os.WriteFile(p.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Force the sandbox stub's landlock_restrict_self to return EPERM.
	t.Setenv("VARLATCH_TEST_RESTRICT_SELF_FAIL", "1")
	t.Setenv("FAKE_CHILD_MODE", "catch-term")
	t.Setenv("FAKE_READY_FILE", childRan)

	var stdout, stderr bytes.Buffer
	code := runServe(p, []string{"serve", "--config", p.ConfPath}, &stdout, &stderr)
	if code != exitConfig {
		t.Fatalf("runServe exit = %d, want %d\nstdout=%s\nstderr=%s", code, exitConfig, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(childRan); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("child binary executed despite landlock_restrict_self failure")
	}
	if strings.Contains(stdout.String(), "Landlock sandbox active") || strings.Contains(stdout.String(), "Landlock sandbox enabled") {
		t.Fatalf("logs falsely claimed sandbox active before stub confirmation:\n%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "landlock_restrict_self") {
		t.Fatalf("stderr missing landlock_restrict_self refusal reason:\n%s", stderr.String())
	}

	st, err := launcherchan.ReadStatusFile(p.DataDir)
	if err != nil || st == nil {
		t.Fatalf("ReadStatusFile: st=%+v err=%v", st, err)
	}
	if st.Sandbox.Active || st.Sandbox.Available {
		t.Fatalf("launcher-status.json claimed sandbox active/available after restrict_self failure: %+v", st.Sandbox)
	}
	if st.Refusal == nil || st.Refusal.Code != "sandbox-unavailable" {
		t.Fatalf("launcher-status.json refusal = %+v, want sandbox-unavailable", st.Refusal)
	}
	if st.Healthy || st.State != "refused" {
		t.Fatalf("launcher-status.json state=%q healthy=%v, want refused/false", st.State, st.Healthy)
	}

	// Verify `launcher status` command formats the sandbox refusal cleanly.
	var statusBuf, statusErr bytes.Buffer
	if scode := runStatus(p, nil, &statusBuf, &statusErr); scode != exitOK {
		t.Fatalf("runStatus exit = %d, err=%q out=%q", scode, statusErr.String(), statusBuf.String())
	}
	if strings.Contains(statusBuf.String(), "sandbox:   active") {
		t.Fatalf("launcher status output claimed active:\n%s", statusBuf.String())
	}
	if !strings.Contains(statusBuf.String(), "sandbox-unavailable") {
		t.Fatalf("launcher status output missing sandbox-unavailable:\n%s", statusBuf.String())
	}
}

func TestNewAdoptionAfterInterruptedStatusWrite(t *testing.T) {
	dir := t.TempDir()
	// Exact launcher status-temp name pattern (regular file) must be tolerated.
	tempFile := filepath.Join(dir, ".launcher-status.0123456789abcdef0123456789abcdef.tmp")
	if err := os.WriteFile(tempFile, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	dh, err := openDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	empty, err := dh.isEmpty()
	if err != nil {
		t.Fatalf("isEmpty: %v", err)
	}
	if !empty {
		t.Fatal("data dir with only a launcher status temp file should be treated as empty for ADOPT=new")
	}

	// A non-matching .launcher-status.*.tmp file must NOT be tolerated.
	badTemp := filepath.Join(dir, ".launcher-status.not-32-hex.tmp")
	if err := os.WriteFile(badTemp, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if empty, err := dh.isEmpty(); err != nil || empty {
		t.Fatalf("non-matching temp file should make isEmpty=false, got empty=%v err=%v", empty, err)
	}
	_ = os.Remove(badTemp)

	// A symlink with the status-temp name must NOT be tolerated.
	_ = os.Remove(tempFile)
	if err := os.Symlink("/etc/passwd", tempFile); err != nil {
		t.Fatal(err)
	}
	if empty, err := dh.isEmpty(); err != nil || empty {
		t.Fatalf("symlink matching status-temp name should make isEmpty=false, got empty=%v err=%v", empty, err)
	}
}

func TestSSLCertFileDirectoryNotGrantedInLandlock(t *testing.T) {
	abi, err := queryLandlockABI()
	if err != nil || abi < requiredLandlockABI {
		t.Skipf("host kernel lacks Landlock ABI >= %d (got abi=%d err=%v)", requiredLandlockABI, abi, err)
	}

	probeBin := buildSandboxProbeChild(t)
	fx := makeSeedFixture(t, "0.60.0", true, probeBin, probeBin)

	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Point SSL_CERT_FILE at outsideDir (a directory, not a regular file):
	// Landlock must NOT grant read access to outsideDir!
	t.Setenv("SSL_CERT_FILE", outsideDir)
	seed, err := verifySeed(fx.paths, "varlatchd")
	if err != nil {
		t.Fatal(err)
	}
	defer seed.file.Close()

	policy := fx.paths.sandboxPolicy(true)
	policy.IncludeSystemRuntime = true

	env := append(os.Environ(),
		"PROBE_DATA_DIR="+fx.paths.DataDir,
		"PROBE_CONF_DIR="+fx.paths.ConfDir,
		"PROBE_RUNTIME_DIR="+fx.paths.RuntimeDir,
		"PROBE_OPT_DIR="+fx.paths.OptDir,
		"PROBE_OUTSIDE_FILE="+outsideSecret,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stdout, stderr, code, err := runSandboxedCommand(ctx, fx.paths, seed.file, []string{"/opt/varlatch/varlatchd"}, env, policy, 64<<10)
	if err != nil || code != 0 {
		t.Fatalf("runSandboxedCommand: code=%d err=%v stdout=%q stderr=%q", code, err, string(stdout), string(stderr))
	}
	var res struct {
		OutsideOpenErr string `json:"outsideOpenErr"`
	}
	if err := json.Unmarshal(stdout, &res); err != nil {
		t.Fatalf("decoding probe output %q: %v", string(stdout), err)
	}
	if !strings.Contains(res.OutsideOpenErr, "permission denied") {
		t.Fatalf("SSL_CERT_FILE pointing to directory broadened Landlock ruleset: outsideOpenErr = %q, want permission denied", res.OutsideOpenErr)
	}

	// Conversely, when SSL_CERT_FILE points to a regular file, that specific
	// file IS readable (while sibling files in the same directory stay denied).
	t.Setenv("SSL_CERT_FILE", outsideSecret)
	env2 := append(os.Environ(),
		"PROBE_DATA_DIR="+fx.paths.DataDir,
		"PROBE_CONF_DIR="+fx.paths.ConfDir,
		"PROBE_RUNTIME_DIR="+fx.paths.RuntimeDir,
		"PROBE_OPT_DIR="+fx.paths.OptDir,
		"PROBE_OUTSIDE_FILE="+outsideSecret,
	)
	seed2, err := verifySeed(fx.paths, "varlatchd")
	if err != nil {
		t.Fatal(err)
	}
	defer seed2.file.Close()
	stdout2, stderr2, code2, err := runSandboxedCommand(ctx, fx.paths, seed2.file, []string{"/opt/varlatch/varlatchd"}, env2, policy, 64<<10)
	if err != nil || code2 != 0 {
		t.Fatalf("runSandboxedCommand (regular file): code=%d err=%v stdout=%q stderr=%q", code2, err, string(stdout2), string(stderr2))
	}
	var res2 struct {
		OutsideOpenErr string `json:"outsideOpenErr"`
	}
	if err := json.Unmarshal(stdout2, &res2); err != nil {
		t.Fatalf("decoding probe output 2 %q: %v", string(stdout2), err)
	}
	if res2.OutsideOpenErr != "" {
		t.Fatalf("regular-file SSL_CERT_FILE should be readable under Landlock, got outsideOpenErr = %q", res2.OutsideOpenErr)
	}
}

func TestQueuedHealthReplyDoesNotUndoStopping(t *testing.T) {
	hs := &healthServer{report: HealthReport{State: "serving", Healthy: true}}
	hs.Update(func(r *HealthReport) {
		r.Healthy = false
		r.State = "stopping"
	})
	if hs.UpdateUnlessStopping(func(r *HealthReport) {
		r.Healthy = true
		r.State = "serving"
	}) {
		t.Fatal("update applied after stopping")
	}
	if got := hs.current(); got.Healthy || got.State != "stopping" {
		t.Fatalf("report = healthy %v state %q, want unhealthy stopping", got.Healthy, got.State)
	}
}
