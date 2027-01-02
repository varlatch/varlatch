// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// The entry --credential-out prints for the mounted destinations file pins
// the default service's archive store, and none for another service.
func TestCredentialOutPinsTheDefaultArchiveStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pairing a hosted backup destination runs on a Linux or macOS host")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body hosted.RedeemRequest
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"deliveryCredential":"vlbd_%043d","installationRef":"hbi_clitest","attempt":%d,"generation":1,"repaired":false,"portalUrl":"https://portal.example.com"}`, 1, body.Attempt)
	}))
	t.Cleanup(srv.Close)
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	old := newHostedControl
	newHostedControl = func(string) (*hosted.Control, error) {
		return hosted.NewControl(srv.URL, hosted.Options{RootCAs: pool})
	}
	t.Cleanup(func() { newHostedControl = old })
	bucket := backup.DefaultArchiveStore(backup.DefaultHostedEndpoint).Bucket
	for _, c := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", nil, true},
		{"another service", []string{"--endpoint", srv.URL}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The credential's directory must be trusted: no symbolic link on
			// its path, which macOS's temporary directory (/var) has.
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			args := append([]string{"admin", "backup", "pair", "--installation-id", "inst_" + strings.Repeat("a", 26),
				"--credential-out", filepath.Join(dir, "credential")}, c.args...)
			var stdout, stderr bytes.Buffer
			code := Main(args, MapEnv{"HOME": t.TempDir(), "VARLATCH_CONFIG_DIR": t.TempDir()},
				IO{Stdin: strings.NewReader("vlbp_" + strings.Repeat("p", 26) + "\n"), Stdout: &stdout, Stderr: &stderr})
			if code != ExitOK || strings.Contains(stdout.String(), bucket) != c.want {
				t.Fatalf("%d %q %q", code, stdout.String(), stderr.String())
			}
		})
	}
}
