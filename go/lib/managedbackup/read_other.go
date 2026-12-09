// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package managedbackup

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// readRegularBounded is the unix reader's rule where managed mode does not
// run: a regular file only (checked before and after opening), at most
// maxBytes.
func readRegularBounded(path string, maxBytes int64) ([]byte, error) {
	if fi, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	return data, nil
}
