// SPDX-License-Identifier: Apache-2.0

package keyprotect

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"
)

// Use the system binary even when an administrator's PATH contains other
// programs. Only tests substitute a stand-in.
var credsPath = "/usr/bin/systemd-creds"

// The same bound used by key promotion. Reject a credential that would
// work on first boot but be unreadable by the next rotation.
const maxSize = 4096

// HasTPM reports full support only (firmware, driver and systemd). The
// has-tpm2 verb first appeared in systemd 251.
func HasTPM(ctx context.Context) bool {
	_, err := run(ctx, nil, "--quiet", "has-tpm2")
	return err == nil
}

func checkInput(name string, data []byte) error {
	if len(data) == 0 || len(data) > maxSize {
		return errors.New("invalid systemd credential size")
	}
	switch name {
	case "root-kek", "root-kek-next", "backup-key":
		return nil
	}
	return errors.New("invalid Varlatch credential name")
}

// Encrypt returns only a credential that decrypts to the same material
// under the intended name. Callers write it with their usual atomic file
// operations. No key file path is ever passed to systemd-creds.
func (p Policy) Encrypt(ctx context.Context, name string, material []byte) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := checkInput(name, material); err != nil {
		return nil, err
	}
	// Explicit protection (including host-only) may skip the TPM probe.
	version, err := run(ctx, nil, "--version")
	if err != nil {
		return nil, err
	}
	var major int
	if _, err := fmt.Sscanf(string(version), "systemd %d", &major); err != nil || major < 251 {
		return nil, errors.New("key protection requires systemd 251 or newer")
	}
	args := []string{"--name=" + name, "--with-key=" + p.WithKey}
	if p.WithKey != "host" {
		// With no explicit option some versions bind to PCR 7.
		args = append(args, "--tpm2-pcrs="+p.PCRs)
	}
	sealed, err := run(ctx, material, append(args, "encrypt", "-", "-")...)
	if err != nil {
		return nil, fmt.Errorf("encrypt %s with %s: %w", name, p.WithKey, err)
	}
	if bytes.Equal(sealed, material) {
		clear(sealed)
		return nil, errors.New("systemd-creds returned the input unchanged")
	}
	opened, err := Decrypt(ctx, name, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(opened)
	if subtle.ConstantTimeCompare(material, opened) != 1 {
		return nil, fmt.Errorf("systemd-creds returned a different key for %s", name)
	}
	return sealed, nil
}

// Decrypt checks the embedded name. The caller clears the returned bytes.
func Decrypt(ctx context.Context, name string, sealed []byte) ([]byte, error) {
	if err := checkInput(name, sealed); err != nil {
		return nil, err
	}
	opened, err := run(ctx, sealed, "--name="+name, "--newline=no", "decrypt", "-", "-")
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", name, err)
	}
	return opened, nil
}

// Key material travels only through pipes. Neither partial output nor
// diagnostics from the child belong in an error or log.
func run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, credsPath, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	var out boundedOutput
	cmd.Stdout = &out
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if err != nil {
		clear(out.data)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("systemd-creds: %w", err)
	}
	if input != nil && len(out.data) == 0 {
		return nil, errors.New("systemd-creds returned an empty credential")
	}
	return out.data, nil
}

type boundedOutput struct{ data []byte }

func (o *boundedOutput) Write(b []byte) (int, error) {
	if len(b) > maxSize-len(o.data) {
		return 0, io.ErrShortBuffer
	}
	o.data = append(o.data, b...)
	return len(b), nil
}
