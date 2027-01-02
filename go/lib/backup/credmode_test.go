// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The bucket key file's mode: the service's group may read it, nobody
// else may, and no group may write it.
func TestCredentialsModeProblem(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix modes")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "bucket-write.json")
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(p)
	gid, ok := FileGID(info)
	if !ok {
		t.Fatal("no group")
	}
	for _, c := range []struct {
		mode    os.FileMode
		service int
		want    string
	}{
		{0o600, gid, ""},
		{0o400, gid, ""},
		{0o640, gid, ""},
		{0o640, -1, ""},
		{0o440, gid, ""},
		{0o640, gid + 1, "is readable by group"},
		{0o600, gid + 1, ""},
		{0o644, gid, "is open to others (mode 0644)"},
		{0o604, gid, "is open to others"},
		{0o660, gid, "may be written by its group (mode 0660)"},
		{0o620, gid, "may be written by its group"},
	} {
		if err := os.Chmod(p, c.mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		got := CredentialsModeProblem(p, info, c.service)
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("mode %04o, service group %d: %q", c.mode, c.service, got)
		}
	}
	info, _ = os.Stat(dir)
	if got := CredentialsModeProblem(dir, info, gid); !strings.Contains(got, "is not a regular file") {
		t.Errorf("a directory: %q", got)
	}
}

func TestReadPrivateCredentials(t *testing.T) {
	dir := t.TempDir()
	// Build synthetic credential values at runtime (never key-shaped literals).
	keyID := strings.Join([]string{"read", "key", "id"}, "-")
	secret := strings.Join([]string{"secret", "material", "never", "echoed"}, "-")
	validJSON := []byte(`{"accessKeyId":"` + keyID + `","secretAccessKey":"` + secret + `"}`)

	good := filepath.Join(dir, "read.json")
	if err := os.WriteFile(good, validJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := ReadPrivateCredentials(good)
	if err != nil || string(c.AccessKeyID) != keyID || string(c.SecretAccessKey) != secret {
		t.Fatalf("valid 0600 file: %v", err)
	}
	// Clear overwrites the very bytes the key held, not only its references.
	held := c.SecretAccessKey
	c.Clear()
	if c.AccessKeyID != nil || c.SecretAccessKey != nil || strings.Trim(string(held), "\x00") != "" {
		t.Fatal("Clear did not wipe the read key's bytes")
	}

	// Escaped JSON strings decode too; unknown members and non-strings are
	// refused, saying nothing of the file's content.
	escaped := filepath.Join(dir, "escaped.json")
	if err := os.WriteFile(escaped, []byte(`{"accessKeyId":"`+keyID+`","secretAccessKey":"a\/b\u0041","sessionToken":"tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := ReadPrivateCredentials(escaped); err != nil || string(k.SecretAccessKey) != "a/bA" || string(k.SessionToken) != "tok" {
		t.Errorf("escaped: %q %v", k.SecretAccessKey, err)
	}
	for _, body := range []string{
		`{"accessKeyId":"` + keyID + `","secretAccessKey":"` + secret + `","extra":"x"}`,
		`{"accessKeyId":"` + keyID + `","secretAccessKey":5}`,
		`{"accessKeyId":"` + keyID + `"}`,
		`[]`,
	} {
		if _, err := ParseReadKey([]byte(body)); err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), keyID) {
			t.Errorf("%s: %v", body, err)
		}
	}

	// Directory is not a regular file.
	if _, err := ReadPrivateCredentials(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}

	// Oversized file is refused.
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, MaxCredentialsBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateCredentials(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized read credentials: %v", err)
	}
	if _, err := ReadCredentials(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized write credentials: %v", err)
	}

	// Invalid JSON never echoes secret bytes in errors.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"accessKeyId":"`+keyID+`","secret":"`+secret+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateCredentials(bad); err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), keyID) {
		t.Errorf("invalid JSON error leaked or succeeded: %v", err)
	}

	// Group- and world-readable modes are refused on Unix.
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o660} {
			p := filepath.Join(dir, "open.json")
			_ = os.Remove(p)
			if err := os.WriteFile(p, validJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			_, err := ReadPrivateCredentials(p)
			if err == nil || !strings.Contains(err.Error(), "accessible to group or others") || strings.Contains(err.Error(), secret) {
				t.Errorf("mode %04o: %v", mode, err)
			}
		}
		// Write credentials still allow 0640 (group readable by the service).
		w := filepath.Join(dir, "write.json")
		if err := os.WriteFile(w, validJSON, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadCredentials(w); err != nil {
			t.Errorf("0640 write credentials: %v", err)
		}
	}
}
