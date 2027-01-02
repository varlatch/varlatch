// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bytes"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// A read credential's secrets are bytes Clear zeroes in place, the token's a
// copy of the file's.
func TestReadCredentialClear(t *testing.T) {
	raw := []byte("vlbt_" + strings.Repeat("z", 43) + "\n")
	c, err := ParseReadCredential("token", raw)
	if err != nil {
		t.Fatal(err)
	}
	tok := c.Token
	c.Clear()
	if c.Token != nil || !bytes.Equal(tok, make([]byte, len(tok))) {
		t.Fatal("the token was not cleared")
	}
	if !bytes.HasPrefix(raw, []byte("vlbt_")) {
		t.Fatal("the token shared the caller's bytes")
	}
	store := backup.ArchiveStore{Endpoint: "https://s3.example.net", Region: "test-region-1", Bucket: "archives"}
	k, err := ParseReadCredential("key", keyFile(t, store, nil))
	if err != nil {
		t.Fatal(err)
	}
	secret := k.Key.SecretAccessKey
	k.Clear()
	if k.Key.SecretAccessKey != nil || len(secret) == 0 || !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("the key's secret was not cleared")
	}
	var none ReadCredential
	none.Clear()
	(*ReadCredential)(nil).Clear()
}
