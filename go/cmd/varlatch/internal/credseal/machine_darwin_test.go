// SPDX-License-Identifier: Apache-2.0

package credseal

import (
	"errors"
	"os"
	"sync"
	"testing"
)

// TestSecureEnclave uses the Mac's own chip: a key file alone opens what
// was sealed, from several goroutines, and a damaged key is rejected
// rather than reported as not usable now. A Mac without a chip the CLI can
// use (a virtual machine) must answer with an error; set
// VARLATCH_TEST_SECURE_ENCLAVE on one that has it.
func TestSecureEnclave(t *testing.T) {
	// Every Mac has the functions, also one without a chip.
	if _, err := load(); err != nil {
		t.Fatal(err)
	}
	k, box, err := NewKey()
	if err != nil {
		if os.Getenv("VARLATCH_TEST_SECURE_ENCLAVE") != "" {
			t.Fatal(err)
		}
		t.Skipf("no key on this Mac: %v", err) // pre-pr:allow-skip: a virtual Mac may have no Secure Enclave
	}
	sealed, err := box.Seal("x", []byte("plain"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKey([]byte(k.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5 {
				again, err := parsed.Open()
				if err != nil {
					t.Error(err)
					return
				}
				if got, err := again.Open("x", sealed); err != nil || string(got) != "plain" {
					t.Errorf("got %q, %v", got, err)
				}
			}
		})
	}
	wg.Wait()
	for name, damage := range map[string]func(*Key){
		"blob":           func(k *Key) { k.blob[len(k.blob)/2] ^= 1 },
		"short blob":     func(k *Key) { k.blob = k.blob[:20] },
		"wrapped":        func(k *Key) { k.wrapped[len(k.wrapped)/2] ^= 1 },
		"wrapped start":  func(k *Key) { k.wrapped[0] ^= 1 },
		"wrapped, short": func(k *Key) { k.wrapped = k.wrapped[:20] },
		"wrapped, cut":   func(k *Key) { k.wrapped = k.wrapped[:len(k.wrapped)-1] },
	} {
		damaged, _ := ParseKey([]byte(k.Encode()))
		damage(damaged)
		if _, err := damaged.Open(); !errors.Is(err, ErrRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
