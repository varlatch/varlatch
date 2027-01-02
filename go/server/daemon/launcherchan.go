// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
)

const (
	launcherChanWriteTimeout = 5 * time.Second
	launcherHealthTimeout    = 3 * time.Second
)

// openLauncherChannel opens the private launcher channel from override (tests)
// or from VARLATCH_LAUNCHER_FD in the environment. Returns (nil, nil) when no
// launcher channel is configured.
func openLauncherChannel(override net.Conn) (net.Conn, error) {
	if override != nil {
		return override, nil
	}
	raw := os.Getenv(launcherchan.EnvFD)
	if raw == "" {
		return nil, nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return nil, fmt.Errorf("%s=%q is not a valid inherited file descriptor", launcherchan.EnvFD, raw)
	}
	f := os.NewFile(uintptr(fd), "launcher-chan")
	if f == nil {
		return nil, fmt.Errorf("%s=%d could not be opened", launcherchan.EnvFD, fd)
	}
	// net.FileConn duplicates fd into a netpoller-managed socket; close the
	// raw wrapper immediately so no duplicate descriptor leaks.
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("%s=%d is not a usable socket: %w", launcherchan.EnvFD, fd, err)
	}
	return conn, nil
}

// launcherState holds the latest launcher-authoritative Status received over
// the private channel (ADR-0076 L3b mode awareness). It is NEVER populated
// from environment variables or files in the data volume.
type launcherState struct {
	cur atomic.Pointer[launcherchan.Status]
}

func (s *launcherState) set(st *launcherchan.Status) {
	if s == nil || st == nil {
		return
	}
	cp := *st
	s.cur.Store(&cp)
}

func (s *launcherState) Status() *launcherchan.Status {
	if s == nil {
		return nil
	}
	st := s.cur.Load()
	if st == nil {
		return nil
	}
	cp := *st
	return &cp
}

func (s *launcherState) Managed() bool {
	if s == nil {
		return false
	}
	return isLauncherManaged(s.cur.Load())
}

// isLauncherManaged reports whether a launcher-authoritative status received
// over the private channel proves managed mode with a usable record.
func isLauncherManaged(st *launcherchan.Status) bool {
	return st != nil && st.Mode == config.ReleasesManaged && st.Record != nil && st.Record.Present && st.Record.Usable
}

type launcherChannel struct {
	conn     net.Conn
	env      *hostEnv
	state    *launcherState
	hostHold bool
	onOpen   func(*launcherchan.UpgradeAudit, *launcherchan.Status)
	log      *slog.Logger

	stopCh   chan struct{}
	stopOnce sync.Once
	done     chan struct{}
	openWG   sync.WaitGroup
}

func startLauncherChannel(ctx context.Context, conn net.Conn, env *hostEnv, state *launcherState, hostHold bool, onOpen func(*launcherchan.UpgradeAudit, *launcherchan.Status), log *slog.Logger) (*launcherChannel, error) {
	lc := &launcherChannel{
		conn:     conn,
		env:      env,
		state:    state,
		hostHold: hostHold,
		onOpen:   onOpen,
		log:      log,
		stopCh:   make(chan struct{}),
		done:     make(chan struct{}),
	}

	report := lc.buildReadyReport(ctx)
	if err := lc.writeMsg(launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready:           &report,
	}); err != nil {
		_ = conn.Close()
		close(lc.done)
		return nil, fmt.Errorf("sending launcher ready report: %w", err)
	}

	go lc.loop(ctx)
	return lc, nil
}

func (lc *launcherChannel) StopCh() <-chan struct{} { return lc.stopCh }

func (lc *launcherChannel) Close() {
	_ = lc.conn.Close()
	<-lc.done
	lc.openWG.Wait()
}

func (lc *launcherChannel) triggerStop() {
	lc.stopOnce.Do(func() {
		close(lc.stopCh)
	})
}

func (lc *launcherChannel) writeMsg(msg launcherchan.Message) error {
	_ = lc.conn.SetWriteDeadline(time.Now().Add(launcherChanWriteTimeout))
	defer func() { _ = lc.conn.SetWriteDeadline(time.Time{}) }()
	return launcherchan.WriteMessage(lc.conn, msg)
}

func (lc *launcherChannel) buildReadyReport(ctx context.Context) launcherchan.ReadyReport {
	hctx, cancel := context.WithTimeout(ctx, launcherHealthTimeout)
	defer cancel()

	serving := lc.env.serving != nil && lc.env.serving.Load()
	var checks launcherchan.ReadyChecks
	if lc.env.ready != nil {
		checks.Schema, checks.RootKEK, checks.Installation = lc.env.ready(hctx)
	}
	maint := false
	if lc.env.admission != nil {
		if g, err := lc.env.admission.Gate(); err != nil || g != nil {
			maint = true
		}
	}
	healthy := serving && lc.dbAlive(hctx)
	return launcherchan.ReadyReport{
		Version:       buildinfo.Version,
		SchemaVersion: db.SchemaVersion,
		Serving:       serving,
		Healthy:       healthy,
		Checks:        checks,
		Maintenance:   maint,
	}
}

func (lc *launcherChannel) buildHealthCheck(ctx context.Context) launcherchan.HealthCheck {
	hctx, cancel := context.WithTimeout(ctx, launcherHealthTimeout)
	defer cancel()

	serving := lc.env.serving != nil && lc.env.serving.Load()
	var checks launcherchan.ReadyChecks
	if lc.env.ready != nil {
		checks.Schema, checks.RootKEK, checks.Installation = lc.env.ready(hctx)
	}
	maint := false
	held := false
	if lc.env.admission != nil {
		if g, err := lc.env.admission.Gate(); err != nil || g != nil {
			maint = true
		}
		held = lc.env.admission.UpgradeHold() != ""
	}
	dbOK := lc.dbAlive(hctx)
	healthy := serving && dbOK
	detail := "ok"
	switch {
	case !serving:
		detail = "listener not serving"
	case !dbOK:
		detail = "database reader ping failed"
	case held:
		detail = "held"
	case maint:
		detail = "maintenance"
	}
	return launcherchan.HealthCheck{
		Healthy:       healthy,
		Serving:       serving,
		Version:       buildinfo.Version,
		SchemaVersion: db.SchemaVersion,
		Checks:        checks,
		Maintenance:   maint,
		Held:          held,
		Detail:        detail,
	}
}

func (lc *launcherChannel) dbAlive(ctx context.Context) bool {
	if lc.env.store == nil {
		return false
	}
	return lc.env.store.Reader().PingContext(ctx) == nil
}

func (lc *launcherChannel) loop(ctx context.Context) {
	defer close(lc.done)
	defer func() { _ = lc.conn.Close() }()

	// Close the connection when ctx is cancelled so any blocked ReadMessage unblocks.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = lc.conn.Close()
		case <-stopWatch:
		}
	}()

	for {
		msg, err := launcherchan.ReadMessage(lc.conn)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			lc.log.Warn("launcher channel read failed; closing channel", "error", err)
			return
		}
		switch msg.Type {
		case launcherchan.TypeOpen:
			if msg.Status != nil {
				lc.state.set(msg.Status)
			}
			if !lc.hostHold && lc.env.admission != nil {
				lc.env.admission.EndUpgrade()
				if lc.onOpen != nil {
					auditInfo := msg.UpgradeAudit
					openStatus := msg.Status
					lc.openWG.Add(1)
					go func() {
						defer lc.openWG.Done()
						lc.onOpen(auditInfo, openStatus)
					}()
				}
				lc.log.Info("launcher lifted start hold: varlatchd answers")
			}
		case launcherchan.TypeStatus:
			if msg.Status != nil {
				lc.state.set(msg.Status)
			}
		case launcherchan.TypeHealthReq:
			hc := lc.buildHealthCheck(ctx)
			if err := lc.writeMsg(launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeHealthResp,
				Health:          &hc,
			}); err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					lc.log.Warn("launcher channel health reply failed", "error", err)
				}
				return
			}
		case launcherchan.TypeStop:
			_ = lc.writeMsg(launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeStopAck,
			})
			lc.log.Info("launcher requested graceful stop over private channel")
			lc.triggerStop()
			return
		default:
			lc.log.Warn("ignoring unexpected launcher channel message", "type", msg.Type)
		}
	}
}
