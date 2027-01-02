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

// readDeniedFor bounds readFile's retries of a read that is denied. A
// replace denies reads for an instant; a file this account may not read
// denies them forever, and is not worth the longer wait.
const readDeniedFor = 200 * time.Millisecond

// ReplaceFile renames from over to. On Windows the replace fails while
// another handle has the file open without FILE_SHARE_DELETE: os.Open (a
// CLI or desktop app reading credentials.json without the lock), and
// virus scanners and the search indexer looking at the file just written.
// Those holds are short, so the replace is retried with a backoff for up
// to replaceRetryFor (as Go's own robustio does), then fails saying why.
func ReplaceFile(from, to string) error {
	return whileHeld(to, func() (time.Duration, error) {
		return replaceRetryFor, os.Rename(from, to)
	})
}

// readFile is os.ReadFile, which fails here while another program replaces
// the file or holds it without sharing it: retried as ReplaceFile is.
func readFile(path string) (data []byte, err error) {
	err = whileHeld(path, func() (time.Duration, error) {
		var err error
		data, err = os.ReadFile(path)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return min(readDeniedFor, replaceRetryFor), err
		}
		return replaceRetryFor, err
	})
	return data, err
}

// whileHeld does do again while another program holds path, for as long as
// do says its error is worth.
func whileHeld(path string, do func() (time.Duration, error)) error {
	start := time.Now()
	wait := time.Millisecond
	for {
		limit, err := do()
		if err == nil || !replaceHeld(err) {
			return err
		}
		left := limit - time.Since(start)
		if left <= 0 {
			return fmt.Errorf("%w (another program kept %s open for over %s; close it and run the command again)", err, path, limit)
		}
		time.Sleep(min(wait, left))
		wait = min(wait*2, 100*time.Millisecond)
	}
}

// readHeld is the error of a read blocked by another open handle: the file
// is there, and what it holds is not known.
func readHeld(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// replaceHeld is the error of a replace blocked by another open handle.
func replaceHeld(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
