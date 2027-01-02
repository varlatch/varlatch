// SPDX-License-Identifier: AGPL-3.0-or-later

package backups

import (
	"os"
	"testing"
)

// HostedOnly says when the selection cannot be read, rather than "not
// hosted-only".
func TestHostedOnlyWhenTheSelectionCannotBeRead(t *testing.T) {
	h := newHostedFixture(t, false)
	s := h.service(nil)
	if only, err := s.HostedOnly(); !only || err != nil {
		t.Fatalf("hosted-only: %t %v", only, err)
	}
	if err := os.WriteFile(h.cfg.BackupDestinationsFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if only, err := s.HostedOnly(); only || err == nil {
		t.Fatalf("unreadable: %t %v", only, err)
	}
}
