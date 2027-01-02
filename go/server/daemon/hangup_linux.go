// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// watchHangUp calls hungUp once the client of conn has closed its end (a
// Unix socket reports POLLHUP once the peer is gone; its shutdown of
// writing alone, which every client does after its request, is only
// POLLRDHUP). The returned func stops the watch and waits for it.
func watchHangUp(conn *net.UnixConn, hungUp func()) func() {
	rc, err := conn.SyscallConn()
	if err != nil {
		return func() {}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			gone := false
			ctrlErr := rc.Control(func(fd uintptr) {
				fds := []unix.PollFd{{Fd: int32(fd)}}
				n, err := unix.Poll(fds, int(hangUpPoll/time.Millisecond))
				gone = err == nil && n > 0 && fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0
			})
			if ctrlErr != nil || gone {
				hungUp()
				return
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

// hangUpPoll is how long each look for a hang-up waits.
const hangUpPoll = 200 * time.Millisecond
