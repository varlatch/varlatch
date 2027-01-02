// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"
)

// mapEnv is an Env from a map.
type mapEnv map[string]string

func (m mapEnv) LookupEnv(key string) (string, bool) {
	v, ok := m[key]
	return v, ok
}

// node is one fake filesystem entry: a directory, a regular file with
// data, or a symlink to target.
type node struct {
	mode   fs.FileMode
	data   []byte
	target string
}

// fakeFS is an in-memory filesystem keyed by the exact path strings a
// table builds (backslashed ones for Windows).
type fakeFS struct {
	nodes map[string]node
	sep   string
	// prefixReads are the limits ReadPrefix was called with.
	prefixReads []int64
}

func newFS(sep string) *fakeFS { return &fakeFS{nodes: map[string]node{}, sep: sep} }

func (f *fakeFS) dir(p string)        { f.nodes[p] = node{mode: fs.ModeDir | 0o755} }
func (f *fakeFS) file(p, data string) { f.nodes[p] = node{mode: 0o644, data: []byte(data)} }
func (f *fakeFS) exe(p, data string)  { f.nodes[p] = node{mode: 0o755, data: []byte(data)} }
func (f *fakeFS) link(p, target string) {
	f.nodes[p] = node{mode: fs.ModeSymlink | 0o777, target: target}
}
func (f *fakeFS) remove(p string)                { delete(f.nodes, p) }
func (f *fakeFS) localState(dir, content string) { f.file(dir+f.sep+"Local State", content) }

type info struct {
	name string
	n    node
}

func (i info) Name() string       { return i.name }
func (i info) Size() int64        { return int64(len(i.n.data)) }
func (i info) Mode() fs.FileMode  { return i.n.mode }
func (i info) ModTime() time.Time { return time.Time{} }
func (i info) IsDir() bool        { return i.n.mode.IsDir() }
func (i info) Sys() any           { return nil }

func (f *fakeFS) Lstat(name string) (fs.FileInfo, error) {
	n, ok := f.nodes[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return info{name, n}, nil
}

func (f *fakeFS) resolve(name string) (string, node, error) {
	for i := 0; i < 40; i++ {
		n, ok := f.nodes[name]
		if !ok {
			return "", node{}, fs.ErrNotExist
		}
		if n.mode&fs.ModeSymlink == 0 {
			return name, n, nil
		}
		t := n.target
		if !strings.HasPrefix(t, "/") {
			t = path.Join(path.Dir(name), t)
		}
		name = t
	}
	return "", node{}, errors.New("too many links")
}

func (f *fakeFS) Stat(name string) (fs.FileInfo, error) {
	p, n, err := f.resolve(name)
	if err != nil {
		return nil, err
	}
	return info{p, n}, nil
}

func (f *fakeFS) ReadFile(name string) ([]byte, error) {
	_, n, err := f.resolve(name)
	if err != nil {
		return nil, err
	}
	if !n.mode.IsRegular() {
		return nil, errors.New("not a file")
	}
	return n.data, nil
}

func (f *fakeFS) ReadPrefix(name string, n int64) ([]byte, error) {
	data, err := f.ReadFile(name)
	if err != nil {
		return nil, err
	}
	f.prefixReads = append(f.prefixReads, n)
	if int64(len(data)) > n {
		data = data[:n]
	}
	return data, nil
}

func (f *fakeFS) Readlink(name string) (string, error) {
	n, ok := f.nodes[name]
	if !ok || n.mode&fs.ModeSymlink == 0 {
		return "", errors.New("not a link")
	}
	return n.target, nil
}

// fakeRegistry holds values by root, key and name; errs makes a key
// unreadable.
type fakeRegistry struct {
	values map[string]string
	errs   map[string]error
}

func regKey(root Root, key, name string) string {
	r := "HKCU"
	if root == HKLM {
		r = "HKLM"
	}
	return r + `\` + key + `|` + name
}

func newRegistry() *fakeRegistry {
	return &fakeRegistry{values: map[string]string{}, errs: map[string]error{}}
}

func (r *fakeRegistry) set(root Root, key, name, value string) {
	r.values[regKey(root, key, name)] = value
}

func (r *fakeRegistry) String(root Root, key, name string) (string, bool, error) {
	if err := r.errs[regKey(root, key, "")]; err != nil {
		return "", false, err
	}
	v, ok := r.values[regKey(root, key, name)]
	return v, ok, nil
}

func (r *fakeRegistry) Exists(root Root, key, name string) (bool, error) {
	if err := r.errs[regKey(root, key, "")]; err != nil {
		return false, err
	}
	_, ok := r.values[regKey(root, key, name)]
	return ok, nil
}

// recorder is a Starter that records every argument vector and answers
// by the program's name.
type recorder struct {
	mu    sync.Mutex
	calls [][]string
	// fail makes a program fail to start; exit makes it exit with an
	// error; hang keeps it running.
	fail, exit, hang map[string]bool
}

func newRecorder() *recorder {
	return &recorder{fail: map[string]bool{}, exit: map[string]bool{}, hang: map[string]bool{}}
}

func (r *recorder) start(argv, env []string) (<-chan error, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string(nil), argv...))
	r.mu.Unlock()
	if r.fail[argv[0]] {
		return nil, errors.New("no such program")
	}
	done := make(chan error, 1)
	switch {
	case r.hang[argv[0]]:
	case r.exit[argv[0]]:
		done <- errors.New("exit status 1")
	default:
		done <- nil
	}
	return done, nil
}

func (r *recorder) programs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.calls {
		out = append(out, c[0])
	}
	return out
}

const twoProfiles = `{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"}}}}`
