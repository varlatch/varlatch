// SPDX-License-Identifier: Apache-2.0

package keyprotect

import (
	"bytes"
	"testing"
)

func TestDropIn(t *testing.T) {
	for _, p := range []Policy{{"tpm2", ""}, {"tpm2", "7"}, {"host+tpm2", "0+7+23"}, {"host", ""}} {
		data, err := p.DropIn()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseDropIn(data); err != nil || got != p {
			t.Fatalf("read back %+v as %+v: %v", p, got, err)
		}
		for _, line := range []string{
			"[Service]",
			"LoadCredentialEncrypted=root-kek:/etc/varlatch/root-kek.cred",
			"LoadCredentialEncrypted=backup-key:/etc/varlatch/backup-key.cred",
		} {
			if !bytes.Contains(data, []byte("\n"+line+"\n")) {
				t.Errorf("missing %s", line)
			}
		}
		for _, bad := range [][]byte{
			nil, data[:len(data)/2], bytes.Replace(data, []byte(".cred"), nil, 1),
			append(data, "LoadCredential=root-kek:/etc/varlatch/root-kek\n"...),
		} {
			if _, err := ParseDropIn(bad); err == nil {
				t.Error("accepted a partial or changed drop-in")
			}
		}
	}
}

func TestRejectProtection(t *testing.T) {
	for _, p := range []Policy{
		{}, {"auto", ""}, {"tpm2-absent", ""}, {"host", "7"}, {"tpm2", "24"},
		{"tpm2", "-1"}, {"tpm2", "7+"}, {"tpm2", "7+7"}, {"host+tpm2", "7\n[Service]"},
	} {
		if _, err := p.DropIn(); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}
