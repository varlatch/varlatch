// SPDX-License-Identifier: Apache-2.0

// Package pathguard resolves filesystem paths with symlink awareness, including
// paths whose leaf or trailing directories do not exist yet, and answers
// containment and disjoint-directory checks without prefix-matching bugs.
package pathguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrEmptyPath is returned when a caller passes an empty or whitespace-only path.
var ErrEmptyPath = errors.New("pathguard: empty path")

// ErrSymlinkLoop is returned when resolving symlinks exceeds the hop limit.
var ErrSymlinkLoop = errors.New("pathguard: too many symlink hops")

const maxSymlinkHops = 40

// Resolve converts path to an absolute, cleaned path with symlinks resolved.
// Unlike filepath.EvalSymlinks, Resolve works when the leaf or several trailing
// directory components do not exist yet: it resolves the nearest existing
// ancestor (following dangling symlinks safely up to the hop limit) and rejoins
// the missing tail.
func Resolve(path string) (string, error) {
	return resolve(path, 0)
}

func resolve(path string, hops int) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", ErrEmptyPath
	}
	if hops > maxSymlinkHops {
		return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, path)
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)

	// Fast path: the full path exists and EvalSymlinks succeeds directly.
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	}

	// Walk up until we find an existing ancestor or a dangling symlink.
	cur := abs
	var tail []string
	for {
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				// Dangling symlink: EvalSymlinks failed because its target is
				// missing. Follow the link target and re-resolve with the tail.
				target, rerr := os.Readlink(cur)
				if rerr != nil {
					return "", rerr
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cur), target)
				}
				resolvedTarget, rerr := resolve(target, hops+1)
				if rerr != nil {
					return "", rerr
				}
				return joinTail(resolvedTarget, tail), nil
			}

			// Existing non-symlink ancestor: resolve any symlinks above it.
			resolved, eerr := filepath.EvalSymlinks(cur)
			if eerr != nil {
				return "", eerr
			}
			return joinTail(filepath.Clean(resolved), tail), nil
		}

		if isSymlinkLoopErr(lerr) {
			return "", fmt.Errorf("%w: %v", ErrSymlinkLoop, lerr)
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			// Permission denied, not-a-directory, or I/O error: fail closed.
			return "", lerr
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			// Reached filesystem root without finding an existing entry.
			return "", lerr
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func joinTail(base string, reversedTail []string) string {
	parts := make([]string, 0, 1+len(reversedTail))
	parts = append(parts, base)
	for i := len(reversedTail) - 1; i >= 0; i-- {
		parts = append(parts, reversedTail[i])
	}
	return filepath.Clean(filepath.Join(parts...))
}

// SamePath reports whether a and b resolve to the exact same filesystem path.
func SamePath(a, b string) (bool, error) {
	ra, err := Resolve(a)
	if err != nil {
		return false, err
	}
	rb, err := Resolve(b)
	if err != nil {
		return false, err
	}
	return ra == rb, nil
}

// WithinDir reports whether candidate resolves to dir itself or any path inside
// dir. Both paths are resolved through symlinks before comparison.
func WithinDir(dir, candidate string) (bool, error) {
	rDir, err := Resolve(dir)
	if err != nil {
		return false, err
	}
	rCand, err := Resolve(candidate)
	if err != nil {
		return false, err
	}
	return isWithinResolved(rDir, rCand), nil
}

// DisjointFromDir reports whether candidate resolves strictly outside
// protectedDir (neither equal to protectedDir nor nested inside it).
func DisjointFromDir(protectedDir, candidate string) (bool, error) {
	within, err := WithinDir(protectedDir, candidate)
	if err != nil {
		return false, err
	}
	return !within, nil
}

// DisjointFromFileDir resolves protectedFile first (including when
// protectedFile itself is a symlink to another directory), takes its resolved
// parent directory, and reports whether candidate resolves strictly outside
// that directory.
func DisjointFromFileDir(protectedFile, candidate string) (bool, error) {
	rFile, err := Resolve(protectedFile)
	if err != nil {
		return false, err
	}
	rCand, err := Resolve(candidate)
	if err != nil {
		return false, err
	}
	return !isWithinResolved(filepath.Dir(rFile), rCand), nil
}

// DisjointDirs reports whether neither dirA nor dirB resolves inside the other.
func DisjointDirs(dirA, dirB string) (bool, error) {
	rA, err := Resolve(dirA)
	if err != nil {
		return false, err
	}
	rB, err := Resolve(dirB)
	if err != nil {
		return false, err
	}
	return !isWithinResolved(rA, rB) && !isWithinResolved(rB, rA), nil
}

func isWithinResolved(dir, candidate string) bool {
	rel, err := filepath.Rel(dir, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}
