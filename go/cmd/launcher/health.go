// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

const (
	healthSocketName = "launcher.sock"
	healthIOBound    = 2 * time.Second
	maxHealthBytes   = 32 << 10
	maxHealthConns   = 16
)

// HealthReport is an alias for launcherchan.Status so the health socket,
// launcher-status.json, `launcher health`, and `launcher status` share one
// canonical structure while preserving L1's top-level JSON fields.
type HealthReport = launcherchan.Status

type healthServer struct {
	ln     net.Listener
	fsPath string // non-empty when bound on the filesystem (for cleanup)

	mu     sync.RWMutex
	report HealthReport

	dataDir *dataDirHandle

	done chan struct{}
	once sync.Once
}

func startHealthServer(paths Paths, initial HealthReport, dataDir *dataDirHandle) (*healthServer, error) {
	ln, fsPath, err := listenHealthSocket(paths)
	if err != nil {
		return nil, err
	}
	initial.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	hs := &healthServer{
		ln:      ln,
		fsPath:  fsPath,
		report:  initial,
		dataDir: dataDir,
		done:    make(chan struct{}),
	}
	hs.persistStatus(initial)
	go hs.serve()
	return hs, nil
}

func (hs *healthServer) Set(r HealthReport) {
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	hs.mu.Lock()
	hs.report = r
	hs.mu.Unlock()
	hs.persistStatus(r)
}

func (hs *healthServer) Update(fn func(*HealthReport)) {
	hs.mu.Lock()
	fn(&hs.report)
	hs.report.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	snap := hs.report
	hs.mu.Unlock()
	hs.persistStatus(snap)
}

// UpdateUnlessStopping applies fn unless shutdown has already published
// state "stopping"; a channel reply queued before SIGTERM must not report
// the child healthy again while it is being stopped.
func (hs *healthServer) UpdateUnlessStopping(fn func(*HealthReport)) bool {
	hs.mu.Lock()
	if hs.report.State == "stopping" {
		hs.mu.Unlock()
		return false
	}
	fn(&hs.report)
	hs.report.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	snap := hs.report
	hs.mu.Unlock()
	hs.persistStatus(snap)
	return true
}

func (hs *healthServer) current() HealthReport {
	hs.mu.RLock()
	r := hs.report
	hs.mu.RUnlock()
	return r
}

func (hs *healthServer) persistStatus(r HealthReport) {
	if hs.dataDir == nil {
		return
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	_ = hs.dataDir.writeStatusAtomic(append(b, '\n'))
}

func (hs *healthServer) serve() {
	sem := make(chan struct{}, maxHealthConns)
	for {
		conn, err := hs.ln.Accept()
		if err != nil {
			select {
			case <-hs.done:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					<-sem
				}()
				// Health/status socket reports only; it never reads or accepts control input.
				_ = c.SetWriteDeadline(time.Now().Add(healthIOBound))
				b, err := json.Marshal(hs.current())
				if err != nil {
					return
				}
				_, _ = c.Write(append(b, '\n'))
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (hs *healthServer) Close() {
	hs.once.Do(func() {
		close(hs.done)
		_ = hs.ln.Close()
		if hs.fsPath != "" {
			_ = os.Remove(hs.fsPath)
		}
	})
}

func queryHealth(paths Paths) (HealthReport, error) {
	var addrs []string
	if paths.HealthSocketOverride != "" {
		addrs = []string{paths.HealthSocketOverride}
	} else {
		fsSock := filepath.Join(paths.RuntimeDir, healthSocketName)
		if fi, err := os.Lstat(fsSock); err == nil && fi.Mode()&fs.ModeSocket != 0 {
			addrs = append(addrs, fsSock)
		}
		if abs := abstractHealthSocket(); abs != "" {
			addrs = append(addrs, abs)
		}
	}
	var lastErr error
	for _, addr := range addrs {
		conn, err := net.DialTimeout("unix", addr, healthIOBound)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(healthIOBound))
		raw, readErr := io.ReadAll(io.LimitReader(conn, maxHealthBytes+1))
		_ = conn.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if len(raw) > maxHealthBytes {
			return HealthReport{}, fmt.Errorf("health response exceeded %d bytes", maxHealthBytes)
		}
		var rep HealthReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			return HealthReport{}, fmt.Errorf("invalid health response: %w", err)
		}
		return rep, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no health socket available")
	}
	return HealthReport{}, lastErr
}

func runHealth(paths Paths, stdout, stderr io.Writer) int {
	rep, err := queryHealth(paths)
	if err != nil {
		fmt.Fprintf(stderr, "launcher health: %v\n", err)
		return exitFail
	}
	b, err := json.Marshal(rep)
	if err != nil {
		fmt.Fprintf(stderr, "launcher health: %v\n", err)
		return exitFail
	}
	fmt.Fprintln(stdout, string(b))
	if !rep.Healthy {
		return exitFail
	}
	return exitOK
}

// runStatus implements `launcher status [--json]` (ADR-0076 Decision 11).
// It queries the running launcher over its read-only socket, falling back to
// launcher-status.json in the data directory if the socket is unavailable.
func runStatus(paths Paths, args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, a := range args {
		if a == "--json" && !asJSON {
			asJSON = true
			continue
		}
		fmt.Fprintln(stderr, "Usage: launcher status [--json]")
		return exitUsage
	}

	source := "live"
	rep, err := queryHealth(paths)
	if err != nil {
		if st, rerr := readStatusHostile(paths.DataDir); rerr == nil && st != nil {
			rep = *st
			source = "file"
		} else {
			fmt.Fprintf(stderr, "launcher status: launcher is not answering (%v)\n", err)
			return exitFail
		}
	}

	if asJSON {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "launcher status: %v\n", err)
			return exitFail
		}
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}

	writeStatusText(stdout, rep, source)
	return exitOK
}

func readStatusHostile(dataDir string) (*launcherchan.Status, error) {
	if dataDir == "" {
		return nil, fs.ErrNotExist
	}
	dh, err := openDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	defer dh.Close()
	raw, err := dh.readRegular(launcherchan.StatusFile, launcherchan.MaxStatusBytes)
	if err != nil {
		return nil, err
	}
	var st launcherchan.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func writeStatusText(w io.Writer, rep HealthReport, source string) {
	signedStr := "signed"
	if !rep.Signed {
		signedStr = "unsigned"
	}
	fmt.Fprintf(w, "launcher %s (%s, seed %s, %s)\n", rep.LauncherVersion, rep.Mode, orNone(rep.SeedVersion), signedStr)
	if source != "live" {
		fmt.Fprintf(w, "source:    %s (launcher socket not answering)\n", launcherchan.StatusFile)
	}
	fmt.Fprintf(w, "state:     %s (healthy: %v)\n", rep.State, rep.Healthy)

	// Sandbox
	if rep.Sandbox.Active {
		fmt.Fprintf(w, "sandbox:   active (Landlock ABI %d, required: %v)\n", rep.Sandbox.ABI, rep.Sandbox.Required)
	} else if rep.Sandbox.Available {
		fmt.Fprintf(w, "sandbox:   available (Landlock ABI %d, inactive; required: %v)\n", rep.Sandbox.ABI, rep.Sandbox.Required)
	} else {
		fmt.Fprintf(w, "sandbox:   unavailable (%s)\n", orNone(rep.Sandbox.Reason))
	}

	// Runtime volume
	if rep.Runtime.Mounted && rep.Runtime.Separate && rep.Runtime.Writable && rep.Runtime.Executable {
		fmt.Fprintln(w, "runtime:   mounted, separate, writable, executable")
	} else if rep.Runtime.Reason != "" {
		fmt.Fprintf(w, "runtime:   not ready (%s)\n", rep.Runtime.Reason)
	} else {
		fmt.Fprintf(w, "runtime:   mounted=%v separate=%v writable=%v executable=%v\n",
			rep.Runtime.Mounted, rep.Runtime.Separate, rep.Runtime.Writable, rep.Runtime.Executable)
	}

	// Record
	if rep.Record == nil || !rep.Record.Present {
		fmt.Fprintln(w, "record:    none")
	} else if !rep.Record.Usable {
		fmt.Fprintf(w, "record:    unusable (%s)\n", orNone(rep.Record.Reason))
	} else {
		fmt.Fprintf(w, "record:    current=%s previous=%s floor=%s (format %d, launcher %s)\n",
			orNone(rep.Record.Current), orNone(rep.Record.Previous), orNone(rep.Record.Floor), rep.Record.Format, orNone(rep.Record.Launcher))
		if len(rep.Record.Undone) > 0 {
			fmt.Fprintf(w, "undone:    %s\n", strings.Join(rep.Record.Undone, ", "))
		}
		if len(rep.Record.Accepted) > 0 {
			fmt.Fprintf(w, "accepted:  %s\n", strings.Join(rep.Record.Accepted, ", "))
		}
	}

	// Child
	childLine := fmt.Sprintf("child:     %s", orNone(rep.Child.State))
	var childDetails []string
	if rep.Child.PID > 0 {
		childDetails = append(childDetails, fmt.Sprintf("pid %d", rep.Child.PID))
	}
	if rep.Child.Version != "" {
		childDetails = append(childDetails, fmt.Sprintf("version %s", rep.Child.Version))
	}
	if rep.Child.SchemaVersion > 0 {
		childDetails = append(childDetails, fmt.Sprintf("schema %d", rep.Child.SchemaVersion))
	}
	if rep.Child.ChannelActive {
		childDetails = append(childDetails, "channel v1")
	}
	if len(childDetails) > 0 {
		childLine += " (" + strings.Join(childDetails, ", ") + ")"
	}
	if rep.Child.HealthDetail != "" {
		childLine += " - " + rep.Child.HealthDetail
	}
	fmt.Fprintln(w, childLine)

	if rep.SeedNotice != "" {
		fmt.Fprintf(w, "seed:      %s\n", rep.SeedNotice)
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintf(w, "warning:   %s\n", warn)
	}
	if rep.Refusal != nil {
		fmt.Fprintf(w, "refusal:   [%s] %s\n", rep.Refusal.Code, rep.Refusal.Reason)
		if rep.Refusal.Remedy != "" {
			fmt.Fprintf(w, "to do:     %s\n", rep.Refusal.Remedy)
		}
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
