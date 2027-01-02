// SPDX-License-Identifier: Apache-2.0

package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// `varlatch migrate --finish --delete-old-data` on a hosted-only Go
// installation (ADR-0040): Go's final archive's hosted copy is checked with
// the operator's Download Token or Archive Read Key, read from its file as
// root and handed to varlatchd's run on standard input, never as an argument;
// without one it is refused before anything is discarded, saying what to
// give; and the deletion waits for a verified copy.

const finishArchive = "0c0c0c0c-1111-4222-8333-444444444444"

func finishAnswer(hostedPassed bool, archive string) []byte {
	v := map[string]bool{"integrity": true, "compatibility": true, "keyMatch": true}
	hv := map[string]bool{"integrity": hostedPassed, "compatibility": true, "keyMatch": true}
	b, _ := json.Marshal(map[string]any{"archiveId": finishArchive, "verification": v, "delivery": map[string]any{"remoteVerification": hv},
		"hostedRemoteVerification": map[string]any{"archiveId": archive, "verification": hv, "retainUntil": "2027-01-01T00:00:00.000Z", "serviceAt": "2026-12-01T00:00:00.000Z"}})
	return b
}

func TestFinalArchiveWithAReadCredential(t *testing.T) {
	dir := t.TempDir()
	tokenFile, keyFile := filepath.Join(dir, "token"), filepath.Join(dir, "key")
	token := "vlbt_" + strings.Repeat("f", 43)
	key, _ := json.Marshal(map[string]any{"kind": "varlatch-archive-read-key", "version": 1, "accessKeyId": "AKIA" + strings.Repeat("F", 8)})
	if os.WriteFile(tokenFile, []byte(token+"\n"), 0o600) != nil || os.WriteFile(keyFile, key, 0o600) != nil {
		t.Fatal("cannot write the files")
	}
	for _, c := range []struct {
		name, kind, file, flag string
		content                []byte
	}{
		{"a Download Token", "token", tokenFile, "--download-token-file", []byte(token + "\n")},
		{"an Archive Read Key", "key", keyFile, "--read-key-file", key},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &fakeRunner{answer: func(call) Ran { return Ran{Answer: finishAnswer(true, finishArchive)} }}
			h := &Host{Varlatchd: "/v/varlatchd", Config: "/etc/varlatch/varlatchd.conf", Run: r, ReadCredential: &ReadCredential{Kind: c.kind, File: c.file}}
			id, hc, err := h.FinalArchive(context.Background())
			if err != nil || id != finishArchive || hc == nil || hc.RetainUntil != "2027-01-01T00:00:00.000Z" || hc.ServiceAt != "2026-12-01T00:00:00.000Z" {
				t.Fatalf("%s %v", id, err)
			}
			got := r.calls[0]
			if !slices.Equal(got.args, []string{"admin", "backup", "run", "--json", "--verify-remote", c.flag, "-", "--config", "/etc/varlatch/varlatchd.conf"}) {
				t.Fatalf("args %v", got.args)
			}
			if !bytes.Equal(got.stdin, c.content) {
				t.Fatal("the credential was not handed over on standard input")
			}
			for _, a := range got.args {
				if strings.Contains(a, token) || strings.Contains(a, "FFFFFFFF") {
					t.Fatal("the credential is an argument")
				}
			}
		})
	}
	t.Run("no verified hosted copy: no archive to discard Go's copy after", func(t *testing.T) {
		for name, answer := range map[string][]byte{
			"the hosted check failed":  finishAnswer(false, finishArchive),
			"another archive's check":  finishAnswer(true, "0d0d0d0d-1111-4222-8333-444444444444"),
			"no hosted check answered": []byte(`{"archiveId":"` + finishArchive + `","verification":{"integrity":true,"compatibility":true,"keyMatch":true},"delivery":{"remoteVerification":{"integrity":true,"compatibility":true,"keyMatch":true}}}`),
		} {
			r := &fakeRunner{answer: func(call) Ran { return Ran{Answer: answer} }}
			h := &Host{Varlatchd: "/v/varlatchd", Run: r, ReadCredential: &ReadCredential{Kind: "token", File: tokenFile}}
			if _, _, err := h.FinalArchive(context.Background()); err == nil {
				t.Fatalf("%s: accepted", name)
			}
		}
	})
	t.Run("hosted-only without one: refused, saying what to give", func(t *testing.T) {
		r := &fakeRunner{answer: func(call) Ran {
			return Ran{Code: 1, Said: []byte("varlatchd admin backup run: the backup destination is the hosted backup service, whose Delivery Credential cannot read: give --download-token-file <file>")}
		}}
		h := &Host{Varlatchd: "/v/varlatchd", Config: "/etc/varlatch/varlatchd.conf", Run: r}
		_, _, err := h.FinalArchive(context.Background())
		if err == nil || !strings.Contains(err.Error(), "varlatch migrate --finish --delete-old-data again with --download-token-file <file>") {
			t.Fatalf("%v", err)
		}
		if r.calls[0].stdin != nil {
			t.Fatal("something was handed over")
		}
	})
	t.Run("a file that is gone at the check", func(t *testing.T) {
		r := &fakeRunner{}
		h := &Host{Varlatchd: "/v/varlatchd", Run: r, ReadCredential: &ReadCredential{Kind: "token", File: filepath.Join(dir, "gone")}}
		if _, _, err := h.FinalArchive(context.Background()); err == nil || len(r.calls) != 0 {
			t.Fatalf("%v (%d runs)", err, len(r.calls))
		}
	})
}

// The hosted copy of the final archive checked again, for a resumed --finish:
// verify-remote with the read credential on standard input; its retention and
// the service's clock answered; no credential, no run.
func TestVerifyFinalArchiveAgain(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	token := "vlbt_" + strings.Repeat("g", 43)
	if os.WriteFile(tokenFile, []byte(token), 0o600) != nil {
		t.Fatal("cannot write the file")
	}
	answer := func(archive string, passed bool) []byte {
		b, _ := json.Marshal(map[string]any{"archiveId": archive, "verification": map[string]bool{"integrity": passed, "compatibility": true, "keyMatch": true},
			"retainUntil": "2027-01-01T00:00:00.000Z", "serviceAt": "2026-12-01T00:00:00.000Z"})
		return b
	}
	r := &fakeRunner{answer: func(call) Ran { return Ran{Answer: answer(finishArchive, true)} }}
	h := &Host{Varlatchd: "/v/varlatchd", Config: "/etc/varlatch/varlatchd.conf", Run: r, ReadCredential: &ReadCredential{Kind: "token", File: tokenFile}}
	hc, err := h.VerifyFinalArchive(context.Background(), finishArchive)
	if err != nil || hc.RetainUntil != "2027-01-01T00:00:00.000Z" || hc.ServiceAt != "2026-12-01T00:00:00.000Z" {
		t.Fatalf("%+v %v", hc, err)
	}
	if !slices.Equal(r.calls[0].args, []string{"admin", "backup", "verify-remote", "--archive", finishArchive, "--json", "--download-token-file", "-", "--config", "/etc/varlatch/varlatchd.conf"}) ||
		string(r.calls[0].stdin) != token {
		t.Fatalf("args %v", r.calls[0].args)
	}
	for name, a := range map[string]Ran{"failed": {Answer: answer(finishArchive, false)}, "another archive": {Answer: answer("0d0d0d0d-1111-4222-8333-444444444444", true)},
		"refused": {Code: 1, Said: []byte("varlatchd admin backup verify-remote: ARCHIVE_UNKNOWN")}} {
		r := &fakeRunner{answer: func(call) Ran { return a }}
		h := &Host{Varlatchd: "/v/varlatchd", Run: r, ReadCredential: &ReadCredential{Kind: "token", File: tokenFile}}
		if _, err := h.VerifyFinalArchive(context.Background(), finishArchive); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	none := &fakeRunner{}
	if _, err := (&Host{Varlatchd: "/v/varlatchd", Run: none}).VerifyFinalArchive(context.Background(), finishArchive); !errors.Is(err, ErrNoReadCredential) || len(none.calls) != 0 {
		t.Fatalf("%v (%d runs)", err, len(none.calls))
	}
}
