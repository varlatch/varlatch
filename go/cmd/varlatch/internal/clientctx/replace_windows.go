// SPDX-License-Identifier: Apache-2.0

//go:build windows

package clientctx

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// replaceRetryFor bounds ReplaceFile's retries (a variable for tests).
var replaceRetryFor = 2 * time.Second

// ReplaceFile renames from over to. On Windows the replace fails while
// another handle has the file open without FILE_SHARE_DELETE: os.Open (a
// CLI or desktop app reading credentials.json without the lock), and
// virus scanners and the search indexer looking at the file just written.
// Those holds are short, so the replace is retried with a backoff for up
// to replaceRetryFor (as Go's own robustio does), then fails saying why.
func ReplaceFile(from, to string) error {
	deadline := time.Now().Add(replaceRetryFor)
	wait := time.Millisecond
	for {
		err := os.Rename(from, to)
		if err == nil || !replaceHeld(err) {
			return err
		}
		left := time.Until(deadline)
		if left <= 0 {
			return fmt.Errorf("%w (another program kept %s open for over %s; close it and run the command again)", err, to, replaceRetryFor)
		}
		time.Sleep(min(wait, left))
		wait = min(wait*2, 100*time.Millisecond)
	}
}

// replaceHeld is the error of a replace blocked by another open handle.
func replaceHeld(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
