// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/varlatch/varlatch/go/lib/release/releasetest"
)

// The test Sigstore (releasetest), which self-update's and the installers'
// tests sign their fake releases with, verifies through the real verifier
// exactly what it signed, for the identity it signed, and nothing else:
// another identity, issuer, file or Sigstore is refused.
func TestTheTestSigstoreVerifies(t *testing.T) {
	s := releasetest.New()
	v, err := NewVerifier(s.TrustedRoot())
	if err != nil {
		t.Fatal(err)
	}
	const version = "0.50.0-rc.2"
	sums := []byte(string(bytes.Repeat([]byte("ab"), 32)) + "  varlatch-0.50.0-rc.2-linux-amd64\n")
	good := s.Sign(sums, Identity(version), Issuer)
	got, err := v.VerifySums(version, sums, good)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["varlatch-0.50.0-rc.2-linux-amd64"]; !ok {
		t.Fatalf("sums %v", got)
	}

	// The trusted root survives the trip through trusted_root.json, as the
	// process tests pass it.
	tr, err := root.NewTrustedRootFromJSON(s.TrustedRootJSON())
	if err != nil {
		t.Fatal(err)
	}
	fromJSON, err := NewVerifier(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fromJSON.VerifySums(version, sums, good); err != nil {
		t.Fatalf("through trusted_root.json: %v", err)
	}

	changed := bytes.Clone(sums)
	changed[0] = 'c'
	other := releasetest.New()
	for name, check := range map[string]func() error{
		"changed SHA256SUMS": func() error { _, err := v.VerifySums(version, changed, good); return err },
		"another release's identity": func() error {
			_, err := v.VerifySums(version, sums, s.Sign(sums, Identity("0.50.0-rc.1"), Issuer))
			return err
		},
		"another workflow": func() error {
			_, err := v.VerifySums(version, sums, s.Sign(sums, "https://github.com/"+Repository+"/.github/workflows/other.yml@refs/tags/v"+version, Issuer))
			return err
		},
		"another repository": func() error {
			_, err := v.VerifySums(version, sums, s.Sign(sums, "https://github.com/someone/varlatch/.github/workflows/release.yml@refs/tags/v"+version, Issuer))
			return err
		},
		"another issuer": func() error {
			_, err := v.VerifySums(version, sums, s.Sign(sums, Identity(version), "https://issuer.releasetest.invalid"))
			return err
		},
		"another Sigstore": func() error {
			_, err := v.VerifySums(version, sums, other.Sign(sums, Identity(version), Issuer))
			return err
		},
		"asked as another version": func() error { _, err := v.VerifySums("0.50.0-rc.3", sums, good); return err },
	} {
		if check() == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// Seed manifests and release SHA256SUMS are signed by the same workflow
// identity, so VerifySumsWithRole refuses the opposite role (ADR-0076
// Decision 1).
func TestSeedSumsAndRoleRefusal(t *testing.T) {
	s := releasetest.New()
	v, err := NewVerifier(s.TrustedRoot())
	if err != nil {
		t.Fatal(err)
	}
	const version = "0.60.0"
	files := map[string][]byte{
		"varlatchd-" + version + "-linux-amd64": []byte("server-binary"),
		"varlatch-" + version + "-linux-amd64":  []byte("cli-binary"),
		"release.json":                          []byte(`{"version":"0.60.0"}`),
	}
	releaseSums := releasetest.Sums(files)
	releaseBundle := s.Sign(releaseSums, Identity(version), Issuer)
	seedSums := releasetest.SeedSums(version, files)
	seedBundle := s.Sign(seedSums, Identity(version), Issuer)

	// Matching roles verify.
	gotRelease, err := v.VerifySumsWithRole(RoleRelease, version, releaseSums, releaseBundle)
	if err != nil {
		t.Fatalf("release role: %v", err)
	}
	if err := gotRelease.Check("release.json", bytes.NewReader(files["release.json"])); err != nil {
		t.Fatalf("release check: %v", err)
	}
	gotSeed, err := v.VerifySumsWithRole(RoleSeed, version, seedSums, seedBundle)
	if err != nil {
		t.Fatalf("seed role: %v", err)
	}
	if err := gotSeed.Check("seed/varlatchd-"+version+"-linux-amd64", bytes.NewReader(files["varlatchd-"+version+"-linux-amd64"])); err != nil {
		t.Fatalf("seed check: %v", err)
	}

	// Opposite roles are refused with ErrWrongRole even with a valid signature.
	if _, err := v.VerifySums(version, seedSums, seedBundle); !errors.Is(err, ErrWrongRole) {
		t.Errorf("seed manifest as VerifySums: got %v, want ErrWrongRole", err)
	}
	if _, err := v.VerifySumsWithRole(RoleRelease, version, seedSums, seedBundle); !errors.Is(err, ErrWrongRole) {
		t.Errorf("seed manifest as RoleRelease: got %v, want ErrWrongRole", err)
	}
	if _, err := v.VerifySumsWithRole(RoleSeed, version, releaseSums, releaseBundle); !errors.Is(err, ErrWrongRole) {
		t.Errorf("release SHA256SUMS as RoleSeed: got %v, want ErrWrongRole", err)
	}

	// A seed manifest whose header version does not match the expected version
	// is refused even when signed under the expected version's identity.
	wrongHeader := releasetest.SeedSums("0.59.0", files)
	wrongHeaderBundle := s.Sign(wrongHeader, Identity(version), Issuer)
	if _, err := v.VerifySumsWithRole(RoleSeed, version, wrongHeader, wrongHeaderBundle); err == nil {
		t.Errorf("seed manifest with mismatched header version verified")
	}

	// Unknown role fails closed.
	if _, err := v.VerifySumsWithRole(SumsRole("other"), version, releaseSums, releaseBundle); err == nil {
		t.Errorf("unknown role verified")
	}

	// ParseSeedSums rejects malformed entries.
	h := strings.Repeat("ab", 32)
	for name, bad := range map[string]string{
		"empty":                  "",
		"no header":              h + "  seed/a\n",
		"leading blank line":     "\n# varlatch seed manifest 0.60.0\n" + h + "  seed/a\n",
		"bad version in header":  "# varlatch seed manifest not-a-ver\n" + h + "  seed/a\n",
		"no entries":             "# varlatch seed manifest 0.60.0\n",
		"missing seed prefix":    "# varlatch seed manifest 0.60.0\n" + h + "  a\n",
		"nested path under seed": "# varlatch seed manifest 0.60.0\n" + h + "  seed/a/b\n",
		"dotdot under seed":      "# varlatch seed manifest 0.60.0\n" + h + "  seed/..\n",
		"empty after seed":       "# varlatch seed manifest 0.60.0\n" + h + "  seed/\n",
		"duplicate entry":        "# varlatch seed manifest 0.60.0\n" + h + "  seed/a\n" + h + "  seed/a\n",
		"second comment":         "# varlatch seed manifest 0.60.0\n# comment\n" + h + "  seed/a\n",
	} {
		if _, _, err := ParseSeedSums([]byte(bad)); err == nil {
			t.Errorf("ParseSeedSums(%s) succeeded", name)
		}
	}
}
