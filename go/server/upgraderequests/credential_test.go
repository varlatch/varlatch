// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"bytes"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/backups"
)

// Secret hands out a copy made under the lock: a Drop at any moment (the
// ceiling's timer) never clears bytes a reader is parsing, and the held bytes
// are zeroed all the same. Run with -race too: reading an alias while Drop
// clears it is a data race.
func TestStagedSecretIsACopyADropCannotClear(t *testing.T) {
	tok := []byte("vlbt_" + strings.Repeat("S", 43))
	stage := func() (*Staged, []byte) {
		st := &Staging{}
		held := bytes.Clone(tok)
		st.Stage("upr_"+strings.Repeat("s", 26), &Supplied{Kind: "token", Secret: held, Received: time.Now()}, backups.HostedIdentity{Name: "hosted"}, "idn_x")
		return st.Claim("upr_" + strings.Repeat("s", 26)), held
	}

	s, held := stage()
	got := s.Secret()
	if !bytes.Equal(got, tok) {
		t.Fatalf("Secret: %q", got)
	}
	s.Drop()
	if !bytes.Equal(got, tok) {
		t.Fatal("a Drop cleared the bytes handed to a reader")
	}
	if !bytes.Equal(held, make([]byte, len(held))) || s.Secret() != nil {
		t.Fatal("dropped, but the held bytes were not zeroed")
	}

	// Concurrently: every copy a reader gets is whole, or nil once dropped.
	for range 50 {
		s, _ := stage()
		var wg sync.WaitGroup
		start := make(chan struct{})
		bad := make(chan string, 8)
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 200 {
					b := s.Secret()
					if b == nil {
						return
					}
					// The Drop runs meanwhile: what was handed out stays whole.
					runtime.Gosched()
					if !bytes.Equal(b, tok) {
						bad <- string(b)
						return
					}
					clear(b)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s.Drop()
		}()
		close(start)
		wg.Wait()
		close(bad)
		for b := range bad {
			t.Fatalf("a reader's copy changed under it: %q", b)
		}
	}
}
