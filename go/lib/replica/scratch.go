// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/internal/gcm"
)

const (
	scratchZstdPrefix = ".vltrep-zstd-"
	partialPrefix     = ".vltrep-partial-"
	openScratchPrefix = ".vltrep-open-"
)

// reservedPrefix is the whole temporary namespace: every temporary name
// above starts with it, and no sealed object may (checkOutPath), so
// RemoveStaleTemps can never delete a published object.
const reservedPrefix = ".vltrep-"

var scratchAAD = []byte("vltrep01-base-scratch-v1")

// checkOutPath refuses a final object path whose basename is in the
// temporary namespace that RemoveStaleTemps deletes.
func checkOutPath(outPath string) error {
	if strings.HasPrefix(filepath.Base(outPath), reservedPrefix) {
		return fmt.Errorf("%w: output name %q uses the reserved %q prefix", ErrFormat, filepath.Base(outPath), reservedPrefix)
	}
	return nil
}

// RemoveStaleTemps removes leftover temporary files and scratch directories
// created by interrupted SealBase, SealSegment, or OpenBase calls in dir,
// matching only this package's exact prefixes (".vltrep-zstd-",
// ".vltrep-partial-", ".vltrep-open-"). Directories matching ".vltrep-open-"
// are removed recursively; symlinks matching a prefix are unlinked without
// following their target; non-matching files and directories are untouched.
// Sealed objects can never match: SealBase and SealSegment refuse an output
// name starting with ".vltrep-".
//
// Callers must run RemoveStaleTemps only in a spool, scratch, or output
// directory they exclusively own, while no SealBase, SealSegment, OpenBase,
// or Rebuilder call is in flight in dir AND every OpenedBase and Rebuilder
// using dir has been closed: an OpenedBase or Rebuilder still holds its
// working file in a ".vltrep-open-" directory, and cross-filesystem Rebuilder
// publication stages ".vltrep-partial-" files in the output directory. A
// directory shared by several restores should be cleaned once, at process
// startup. Replication daemons call it on their spool and scratch
// directories at startup.
func isStaleTempName(name string) bool {
	return strings.HasPrefix(name, scratchZstdPrefix) ||
		strings.HasPrefix(name, partialPrefix) ||
		strings.HasPrefix(name, openScratchPrefix)
}

func RemoveStaleTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !isStaleTempName(name) {
			continue
		}
		full := filepath.Join(dir, name)
		var rerr error
		if e.Type()&os.ModeSymlink != 0 {
			rerr = os.Remove(full)
		} else {
			rerr = os.RemoveAll(full)
		}
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			errs = append(errs, rerr)
		}
	}
	return errors.Join(errs...)
}

// RemoveStaleTempsRoot performs the same stale temporary cleanup as
// RemoveStaleTemps strictly relative to the already-opened os.Root handle dir,
// without reopening any path outside dir.
func RemoveStaleTempsRoot(dir *os.Root) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	entries, rerr := d.ReadDir(-1)
	_ = d.Close()
	if rerr != nil {
		return rerr
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !isStaleTempName(name) {
			continue
		}
		var err error
		if e.Type()&os.ModeSymlink != 0 {
			err = dir.Remove(name)
		} else {
			err = dir.RemoveAll(name)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type gcmEncryptWriter struct {
	w   *bufio.Writer
	s   *gcm.Stream
	buf []byte
}

func (g *gcmEncryptWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), len(g.buf))
		if err := g.s.XOR(g.buf[:n], p[:n]); err != nil {
			return total, err
		}
		if _, err := g.w.Write(g.buf[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func verifyEncryptedScratch(f *os.File, key, nonce, tag []byte, want int64) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gs, err := gcm.New(key, nonce, scratchAAD, true)
	if err != nil {
		return err
	}
	buf := make([]byte, streamChunk)
	defer clear(buf)
	var seen int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			seen += int64(n)
			if seen > want {
				return fmt.Errorf("%w: encrypted scratch grew during verify", ErrIntegrity)
			}
			if err := gs.XOR(buf[:n], buf[:n]); err != nil {
				return fmt.Errorf("%w: %v", ErrIntegrity, err)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if seen != want || !gs.Verify(tag) {
		return fmt.Errorf("%w: encrypted base scratch tag mismatch", ErrIntegrity)
	}
	return nil
}

type gcmDecryptReader struct {
	r        io.Reader
	s        *gcm.Stream
	tag      [gcm.TagSize]byte
	want     int64
	seen     int64
	verified bool
}

func (g *gcmDecryptReader) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	if n > 0 {
		g.seen += int64(n)
		if g.seen > g.want {
			clear(p[:n])
			return 0, fmt.Errorf("%w: encrypted scratch grew during pass 2", ErrIntegrity)
		}
		if xerr := g.s.XOR(p[:n], p[:n]); xerr != nil {
			clear(p[:n])
			return 0, fmt.Errorf("%w: %v", ErrIntegrity, xerr)
		}
	}
	if err == io.EOF && !g.verified {
		g.verified = true
		if g.seen != g.want || !g.s.Verify(g.tag[:]) {
			clear(p[:n])
			return 0, fmt.Errorf("%w: encrypted base scratch verification failed", ErrIntegrity)
		}
	}
	return n, err
}
