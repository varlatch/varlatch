// SPDX-License-Identifier: Apache-2.0

package credseal

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// The Secure Enclave, through Security.framework, without cgo: the release
// is cross-built with CGO_ENABLED=0. dlopen and dlsym are reached as
// golang.org/x/sys/unix reaches libSystem, and every other function is
// called by the address dlsym gives. The frameworks are loaded only when a
// key is first used.

//go:cgo_import_dynamic libc_dlopen dlopen "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_dlsym dlsym "/usr/lib/libSystem.B.dylib"

var dlopenAddr, dlsymAddr uintptr

// syscall6 calls the C function at fn, as x/sys/unix does.
//
//go:linkname syscall6 syscall.syscall6
func syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

const (
	rtldLazy = 1
	utf8     = 0x08000100 // kCFStringEncodingUTF8
	sInt64   = 4          // kCFNumberSInt64Type
	// kSecAccessControlPrivateKeyUsage: the key may be used, with nobody
	// present.
	privateKeyUsage = 1 << 30
	// CryptoTokenKit's TKErrorCodeCorruptedData: the chip does not accept
	// the key's blob, or what it is asked to decrypt. errSecParam is the
	// answer when either is cut short. Neither passes with time.
	corruptedData = -3
	errSecParam   = -50
)

// ref is a Core Foundation object (an address the Go runtime does not own).
type ref uintptr

type enclave struct{}

func machine() Protector { return enclave{} }

func (enclave) Kind() string { return "secure-enclave" }

// frameworks are the functions and constants used, loaded once.
type frameworks struct {
	fn    map[string]uintptr
	konst map[string]ref
	// The addresses of two structs CFDictionaryCreateMutable takes.
	keyCallbacks, valueCallbacks uintptr
}

var load = sync.OnceValues(func() (*frameworks, error) {
	const dir = "/System/Library/Frameworks/"
	f := &frameworks{fn: map[string]uintptr{}, konst: map[string]ref{}}
	for _, lib := range []struct {
		path          string
		fns, constant []string
	}{
		{dir + "CoreFoundation.framework/CoreFoundation", []string{
			"CFDataCreate", "CFDataGetBytePtr", "CFDataGetLength", "CFDictionaryCreateMutable", "CFDictionaryGetValue", "CFDictionarySetValue",
			"CFErrorGetCode", "CFErrorGetDomain", "CFNumberCreate", "CFRelease", "CFStringCreateWithCString", "CFStringGetCString",
		}, []string{"kCFBooleanFalse"}},
		{dir + "Security.framework/Security", []string{
			"SecAccessControlCreateWithFlags", "SecKeyCopyAttributes", "SecKeyCopyPublicKey", "SecKeyCreateDecryptedData",
			"SecKeyCreateEncryptedData", "SecKeyCreateRandomKey", "SecKeyCreateWithData",
		}, []string{
			"kSecAttrAccessControl", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrIsPermanent", "kSecAttrKeyClass",
			"kSecAttrKeyClassPrivate", "kSecAttrKeySizeInBits", "kSecAttrKeyType", "kSecAttrKeyTypeECSECPrimeRandom", "kSecAttrTokenID",
			"kSecAttrTokenIDSecureEnclave", "kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM", "kSecPrivateKeyAttrs",
		}},
	} {
		path := append([]byte(lib.path), 0)
		h, _, _ := syscall6(dlopenAddr, uintptr(unsafe.Pointer(&path[0])), rtldLazy, 0, 0, 0, 0)
		if h == 0 {
			return nil, errors.New("macOS does not load " + lib.path)
		}
		symbol := func(name string) (uintptr, error) {
			c := append([]byte(name), 0)
			p, _, _ := syscall6(dlsymAddr, h, uintptr(unsafe.Pointer(&c[0])), 0, 0, 0, 0)
			if p == 0 {
				return 0, errors.New("macOS has no " + name)
			}
			return p, nil
		}
		for _, name := range lib.fns {
			p, err := symbol(name)
			if err != nil {
				return nil, err
			}
			f.fn[name] = p
		}
		for _, name := range lib.constant {
			p, err := symbol(name)
			if err != nil {
				return nil, err
			}
			f.konst[name] = *(*ref)(pointer(p))
		}
		if f.keyCallbacks == 0 {
			var err error
			if f.keyCallbacks, err = symbol("kCFTypeDictionaryKeyCallBacks"); err != nil {
				return nil, err
			}
			if f.valueCallbacks, err = symbol("kCFTypeDictionaryValueCallBacks"); err != nil {
				return nil, err
			}
		}
	}
	return f, nil
})

// pointer is an address outside the Go heap as a pointer.
func pointer(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

// session is one use of the frameworks: what it makes is released at its
// end.
type session struct {
	*frameworks
	made []ref
	pins runtime.Pinner
}

func newSession() (*session, error) {
	f, err := load()
	if err != nil {
		return nil, err
	}
	return &session{frameworks: f}, nil
}

func (s *session) end() {
	for _, r := range s.made {
		s.call("CFRelease", uintptr(r))
	}
	s.pins.Unpin()
}

// call calls a C function. A pointer to Go memory among args must have
// been given by address, which pins it.
func (s *session) call(name string, args ...uintptr) uintptr {
	var a [6]uintptr
	copy(a[:], args)
	r, _, _ := syscall6(s.fn[name], a[0], a[1], a[2], a[3], a[4], a[5])
	return r
}

// address pins Go memory until the session ends and gives its address.
func address[T any](s *session, p *T) uintptr {
	s.pins.Pin(p)
	return uintptr(unsafe.Pointer(p))
}

// own notes an object the session must release (a Create or Copy
// function's answer).
func (s *session) own(r uintptr) ref {
	if r != 0 {
		s.made = append(s.made, ref(r))
	}
	return ref(r)
}

func (s *session) data(b []byte) ref {
	if len(b) == 0 {
		return s.own(s.call("CFDataCreate", 0, 0, 0))
	}
	return s.own(s.call("CFDataCreate", 0, address(s, &b[0]), uintptr(len(b))))
}

func (s *session) bytes(d ref) []byte {
	n := s.call("CFDataGetLength", uintptr(d))
	if n == 0 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice((*byte)(pointer(s.call("CFDataGetBytePtr", uintptr(d)))), n)...)
}

func (s *session) text(v string) ref {
	c := append([]byte(v), 0)
	return s.own(s.call("CFStringCreateWithCString", 0, address(s, &c[0]), utf8))
}

func (s *session) number(v int64) ref {
	p := new(int64)
	*p = v
	return s.own(s.call("CFNumberCreate", 0, sInt64, address(s, p)))
}

func (s *session) dict(pairs ...ref) ref {
	d := s.own(s.call("CFDictionaryCreateMutable", 0, 0, s.keyCallbacks, s.valueCallbacks))
	for i := 0; i < len(pairs); i += 2 {
		s.call("CFDictionarySetValue", uintptr(d), uintptr(pairs[i]), uintptr(pairs[i+1]))
	}
	return d
}

// try calls a function whose last argument is a CFErrorRef's address and
// whose answer is an object, nil for a failure.
func (s *session) try(what, name string, args ...uintptr) (ref, error) {
	failure := new(uintptr)
	if r := s.own(s.call(name, append(args, address(s, failure))...)); r != 0 {
		return r, nil
	}
	e := s.own(*failure)
	if e == 0 {
		return 0, fmt.Errorf("the Secure Enclave did not %s", what)
	}
	code := int64(s.call("CFErrorGetCode", uintptr(e)))
	domain := ""
	buffer := make([]byte, 128)
	if s.call("CFStringGetCString", s.call("CFErrorGetDomain", uintptr(e)), address(s, &buffer[0]), uintptr(len(buffer)), utf8)&0xff != 0 {
		name, _, _ := bytes.Cut(buffer, []byte{0})
		domain = string(name)
	}
	if domain == "CryptoTokenKit" && code == corruptedData || domain == "NSOSStatusErrorDomain" && code == errSecParam {
		return 0, ErrRejected
	}
	return 0, fmt.Errorf("the Secure Enclave did not %s (%s %d)", what, domain, code)
}

// blobAttribute is kSecAttrTokenOID, which Apple's public headers do not
// declare: a key's blob, which CryptoKit gives as dataRepresentation.
const blobAttribute = "toid"

func (s *session) algorithm() uintptr {
	return uintptr(s.konst["kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM"])
}

func (enclave) Wrap(dataKey []byte) (blob, wrapped []byte, err error) {
	s, err := newSession()
	if err != nil {
		return nil, nil, err
	}
	defer s.end()
	k := s.konst
	access, err := s.try("make a key", "SecAccessControlCreateWithFlags", 0, uintptr(k["kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"]), privateKeyUsage)
	if err != nil {
		return nil, nil, err
	}
	// Not permanent: nothing is stored in a keychain, and the blob is the
	// only way back to the key.
	key, err := s.try("make a key", "SecKeyCreateRandomKey", uintptr(s.dict(
		k["kSecAttrKeyType"], k["kSecAttrKeyTypeECSECPrimeRandom"],
		k["kSecAttrKeySizeInBits"], s.number(256),
		k["kSecAttrTokenID"], k["kSecAttrTokenIDSecureEnclave"],
		k["kSecPrivateKeyAttrs"], s.dict(k["kSecAttrIsPermanent"], k["kCFBooleanFalse"], k["kSecAttrAccessControl"], access),
	)))
	if err != nil {
		return nil, nil, err
	}
	var held uintptr
	if attributes := s.own(s.call("SecKeyCopyAttributes", uintptr(key))); attributes != 0 {
		held = s.call("CFDictionaryGetValue", uintptr(attributes), uintptr(s.text(blobAttribute)))
	}
	public := s.own(s.call("SecKeyCopyPublicKey", uintptr(key)))
	if held == 0 || public == 0 {
		return nil, nil, errors.New("the Secure Enclave did not give the new key")
	}
	sealed, err := s.try("encrypt", "SecKeyCreateEncryptedData", uintptr(public), s.algorithm(), uintptr(s.data(dataKey)))
	if err != nil {
		return nil, nil, err
	}
	return s.bytes(ref(held)), s.bytes(sealed), nil
}

func (enclave) Unwrap(blob, wrapped []byte) ([]byte, error) {
	s, err := newSession()
	if err != nil {
		return nil, err
	}
	defer s.end()
	k := s.konst
	key, err := s.try("open the key", "SecKeyCreateWithData", uintptr(s.data(nil)), uintptr(s.dict(
		k["kSecAttrKeyType"], k["kSecAttrKeyTypeECSECPrimeRandom"],
		k["kSecAttrKeyClass"], k["kSecAttrKeyClassPrivate"],
		k["kSecAttrTokenID"], k["kSecAttrTokenIDSecureEnclave"],
		s.text(blobAttribute), s.data(blob),
	)))
	if err != nil {
		return nil, err
	}
	plain, err := s.try("decrypt", "SecKeyCreateDecryptedData", uintptr(key), s.algorithm(), uintptr(s.data(wrapped)))
	if err != nil {
		return nil, err
	}
	return s.bytes(plain), nil
}
