// SPDX-License-Identifier: Apache-2.0

// Package keyprotect handles the encrypted systemd credentials shared by
// setup and host administration. The service receives ordinary credentials.
package keyprotect

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DropInPath sorts before rotation.conf. The protection choice has to
// survive restarts so rotation can seal the next key the same way.
const DropInPath = "/etc/systemd/system/varlatchd.service.d/key-protection.conf"

// Policy describes an encrypted installation. There is deliberately no
// automatic mode: a missing TPM must never select a weaker key.
type Policy struct {
	WithKey string // systemd-creds --with-key
	PCRs    string // empty means explicitly unbound
}

func (p Policy) Validate() error {
	switch p.WithKey {
	case "host":
		if p.PCRs != "" {
			return errors.New("PCRs require TPM protection")
		}
	case "tpm2", "host+tpm2":
		if p.PCRs != "" {
			var seen [24]bool
			for index := range strings.SplitSeq(p.PCRs, "+") {
				n, err := strconv.Atoi(index)
				if err != nil || n < 0 || n >= len(seen) || strconv.Itoa(n) != index || seen[n] {
					return errors.New("specify each TPM PCR once, as numbers from 0 to 23 separated by +")
				}
				seen[n] = true
			}
		}
	default:
		return errors.New("key protection requires tpm2, host+tpm2 or host")
	}
	return nil
}

const header = "# Varlatch key protection: "

// DropIn overrides the two credentials by ID, preserving unrelated
// credentials, and replaces the unit's asserts on the plain files, which an
// installed unit keeps across upgrades.
func (p Policy) DropIn() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, header+"%s pcrs=%s\n"+
		"[Unit]\n"+
		"# The unit asserts the plain key files. An empty value drops its asserts.\n"+
		"AssertPathExists=\n"+
		"AssertPathExists=/etc/varlatch/varlatchd.conf\n"+
		"AssertPathExists=/etc/varlatch/root-kek.cred\n"+
		"AssertPathExists=/etc/varlatch/backup-key.cred\n"+
		"[Service]\n"+
		"LoadCredentialEncrypted=root-kek:/etc/varlatch/root-kek.cred\n"+
		"LoadCredentialEncrypted=backup-key:/etc/varlatch/backup-key.cred\n", p.WithKey, p.PCRs), nil
}

// ParseDropIn recognizes only the complete file we generate. A partial
// write or an edited directive cannot authorize a different key layout.
func ParseDropIn(data []byte) (Policy, error) {
	line, _, _ := strings.Cut(string(data), "\n")
	mode, pcrs, _ := strings.Cut(strings.TrimPrefix(line, header), " pcrs=")
	p := Policy{WithKey: mode, PCRs: pcrs}
	if want, err := p.DropIn(); err != nil || !bytes.Equal(data, want) {
		return Policy{}, errors.New("unrecognized Varlatch key protection drop-in: check both encrypted credential paths and the protection settings")
	}
	return p, nil
}
