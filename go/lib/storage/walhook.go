// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"database/sql/driver"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"unsafe"

	"modernc.org/libc"
	sqlite3 "modernc.org/sqlite/lib"
)

// walHookFn receives SQLite's xWalCallback notification after a commit to a
// WAL-mode database. Returning SQLITE_OK leaves checkpointing to our own
// checkpointer (connections already run with wal_autocheckpoint=0).
type walHookFn func(dbName string, nFrames int32) int32

var walHookHandlers = struct {
	mu sync.RWMutex
	m  map[uintptr]walHookFn
}{
	m: make(map[uintptr]walHookFn),
}

// walHookTrampoline matches SQLite's xWalCallback signature in modernc.org/sqlite/lib:
// int (*)(void *pArg, sqlite3 *db, const char *zDbName, int nEntry).
func walHookTrampoline(_ *libc.TLS, pArg, _, zDbName uintptr, nEntry int32) int32 {
	walHookHandlers.mu.RLock()
	fn := walHookHandlers.m[pArg]
	walHookHandlers.mu.RUnlock()
	if fn == nil {
		return sqlite3.SQLITE_OK
	}
	return fn(libc.GoString(zDbName), nEntry)
}

// cFuncPointer converts a top-level Go function to the function pointer value
// expected by modernc.org/sqlite/lib, matching modernc.org/sqlite's own
// commit/rollback/pre-update hook registration.
func cFuncPointer[T any](f T) uintptr {
	return *(*uintptr)(unsafe.Pointer(&struct{ f T }{f}))
}

var libcTLSType = reflect.TypeOf((*libc.TLS)(nil))

// extractSQLiteHandle reads modernc.org/sqlite's unexported sqlite3 handle and
// TLS pointer from a raw driver connection so we can call lib.Xsqlite3_wal_hook
// without patching the driver. Fails closed if the driver layout changes.
func extractSQLiteHandle(dc driver.Conn) (uintptr, *libc.TLS, error) {
	v := reflect.ValueOf(dc)
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return 0, nil, fmt.Errorf("storage: unexpected sqlite driver connection %T", dc)
	}
	elem := v.Elem()
	dbField := elem.FieldByName("db")
	if !dbField.IsValid() || dbField.Kind() != reflect.Uintptr {
		return 0, nil, fmt.Errorf("storage: sqlite driver connection %T lacks uintptr db field", dc)
	}
	tlsField := elem.FieldByName("tls")
	if !tlsField.IsValid() || tlsField.Type() != libcTLSType {
		return 0, nil, fmt.Errorf("storage: sqlite driver connection %T lacks *libc.TLS tls field", dc)
	}
	db := uintptr(dbField.Uint())
	tls := (*libc.TLS)(tlsField.UnsafePointer())
	if db == 0 || tls == nil {
		return 0, nil, fmt.Errorf("storage: sqlite driver connection %T has nil db/tls handle", dc)
	}
	return db, tls, nil
}

// registerWALHook installs fn as the sqlite3_wal_hook on dc and returns an
// idempotent unregister function that clears the hook before dc closes.
//
// Connections opened by DB already set _pragma=wal_autocheckpoint(0) during
// driver Connect before this runs; returning SQLITE_OK from fn preserves our
// own checkpoint scheduling and keeps PRAGMA wal_autocheckpoint reporting 0.
var walHookTestErr atomic.Pointer[error]

// SetWALHookFailureForTest injects an error into registerWALHook for tests and
// returns a restore function.
func SetWALHookFailureForTest(err error) func() {
	var prev *error
	if err != nil {
		prev = walHookTestErr.Swap(&err)
	} else {
		prev = walHookTestErr.Swap(nil)
	}
	return func() { walHookTestErr.Store(prev) }
}

func registerWALHook(dc driver.Conn, fn walHookFn) (func(), error) {
	if p := walHookTestErr.Load(); p != nil {
		return nil, *p
	}
	db, tls, err := extractSQLiteHandle(dc)
	if err != nil {
		return nil, err
	}
	walHookHandlers.mu.Lock()
	walHookHandlers.m[db] = fn
	walHookHandlers.mu.Unlock()
	sqlite3.Xsqlite3_wal_hook(tls, db, cFuncPointer(walHookTrampoline), db)

	var once sync.Once
	return func() {
		once.Do(func() {
			walHookHandlers.mu.Lock()
			delete(walHookHandlers.m, db)
			walHookHandlers.mu.Unlock()
			sqlite3.Xsqlite3_wal_hook(tls, db, 0, 0)
		})
	}, nil
}
