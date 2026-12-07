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
	"sync"
	"time"
)

const (
	healthSocketName = "launcher.sock"
	healthIOBound    = 2 * time.Second
	maxHealthBytes   = 8 << 10
	maxHealthConns   = 16
)

// HealthReport is what the launcher reports over its read-only health socket.
// In slice L1, Healthy reflects child process state ("serving" once the seed
// varlatchd process has started, false before start or once stopping/exited):
// ADR-0076 Decision 2 restricts the launcher to reading only `releases` from
// varlatchd.conf (not `listen`), and the /healthz check belongs to slice L2's
// private channel.
type HealthReport struct {
	Healthy         bool   `json:"healthy"`
	State           string `json:"state"`
	LauncherVersion string `json:"launcherVersion"`
	Mode            string `json:"mode"`
	Signed          bool   `json:"signed"`
	Unsigned        bool   `json:"unsigned,omitempty"`
	SeedVersion     string `json:"seedVersion,omitempty"`
	PID             int    `json:"pid,omitempty"`
}

type healthServer struct {
	ln     net.Listener
	fsPath string // non-empty when bound on the filesystem (for cleanup)

	mu     sync.RWMutex
	report HealthReport

	done chan struct{}
	once sync.Once
}

func startHealthServer(paths Paths, initial HealthReport) (*healthServer, error) {
	ln, fsPath, err := listenHealthSocket(paths)
	if err != nil {
		return nil, err
	}
	hs := &healthServer{
		ln:     ln,
		fsPath: fsPath,
		report: initial,
		done:   make(chan struct{}),
	}
	go hs.serve()
	return hs, nil
}

func (hs *healthServer) Set(r HealthReport) {
	hs.mu.Lock()
	hs.report = r
	hs.mu.Unlock()
}

func (hs *healthServer) current() HealthReport {
	hs.mu.RLock()
	r := hs.report
	hs.mu.RUnlock()
	return r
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
				// Health reports only; it never reads or accepts control input.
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
