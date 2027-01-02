// SPDX-License-Identifier: Apache-2.0

package upgraderequest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestContainerRequestRoundTripAndHostRefusal(t *testing.T) {
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	reqID := "upr_" + strings.Repeat("a", 26)
	idnID := "idn_" + strings.Repeat("b", 26)

	up := NewContainerUpgradeRequest(reqID, "0.61.0", "stg_0123456789abcdef", idnID, now)
	raw, err := up.Encode()
	if err != nil {
		t.Fatalf("Encode upgrade: %v", err)
	}
	got, err := ParseContainerRequest(raw)
	if err != nil {
		t.Fatalf("ParseContainerRequest upgrade: %v", err)
	}
	if got != up {
		t.Fatalf("got %+v, want %+v", got, up)
	}
	if !got.Current(now.Add(5 * time.Minute)) {
		t.Fatal("expected request to be current at +5m")
	}
	if got.Current(now.Add(Lifetime)) {
		t.Fatal("expected request to be expired at +Lifetime")
	}
	if got.Current(now.Add(-MaxSkew - time.Second)) {
		t.Fatal("expected future-dated request beyond MaxSkew to be refused")
	}

	// Host ParseRequest MUST refuse container requests (format 2 + unknown fields).
	if _, err := ParseRequest(raw); err == nil {
		t.Fatal("host ParseRequest accepted container request; must refuse")
	}

	// Rollback request: stagingId empty, version optional.
	rb := NewContainerRollbackRequest(reqID, "", idnID, now)
	rbRaw, err := rb.Encode()
	if err != nil {
		t.Fatalf("Encode rollback: %v", err)
	}
	rbGot, err := ParseContainerRequest(rbRaw)
	if err != nil {
		t.Fatalf("ParseContainerRequest rollback: %v", err)
	}
	if rbGot != rb {
		t.Fatalf("rollback got %+v, want %+v", rbGot, rb)
	}
	if _, err := ParseRequest(rbRaw); err == nil {
		t.Fatal("host ParseRequest accepted rollback container request; must refuse")
	}

	// Rollback with stagingId must be rejected.
	badRB := rb
	badRB.StagingID = "stg_bad"
	if err := badRB.Check(); err == nil {
		t.Fatal("rollback with stagingId passed Check")
	}

	// Upgrade without stagingId or traversal stagingId must be rejected.
	for _, badStg := range []string{"", "../escape", "a/b", ".hidden", strings.Repeat("x", 65)} {
		bad := up
		bad.StagingID = badStg
		if err := bad.Check(); err == nil {
			t.Fatalf("stagingId %q unexpectedly passed Check", badStg)
		}
	}

	// WriteContainerRequest writes atomically and refuses duplicate pending.
	dir := t.TempDir()
	if err := WriteContainerRequest(dir, up); err != nil {
		t.Fatalf("WriteContainerRequest: %v", err)
	}
	if err := WriteContainerRequest(dir, up); err != ErrPending {
		t.Fatalf("second WriteContainerRequest = %v, want ErrPending", err)
	}
	onDisk, err := os.ReadFile(filepath.Join(dir, Dir, RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseContainerRequest(onDisk); err != nil {
		t.Fatalf("on-disk request failed parse: %v", err)
	}
}

func TestCancelMarkerRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	reqID := "upr_" + strings.Repeat("c", 26)
	idnID := "idn_" + strings.Repeat("d", 26)

	cm := NewCancelMarker(reqID, idnID, now)
	dir := t.TempDir()
	if err := WriteCancelMarker(dir, cm); err != nil {
		t.Fatalf("WriteCancelMarker: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, Dir, CancelFile))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCancelMarker(raw)
	if err != nil {
		t.Fatalf("ParseCancelMarker: %v", err)
	}
	if got != cm {
		t.Fatalf("got %+v, want %+v", got, cm)
	}
	// Invalid requestId rejected.
	bad := cm
	bad.RequestID = "not-a-request-id"
	if err := bad.Check(); err == nil {
		t.Fatal("invalid requestId passed Check")
	}
}

func TestConfirmMarkerRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	reqID := "upr_" + strings.Repeat("e", 26)
	idnID := "idn_" + strings.Repeat("f", 26)
	fromDig := strings.Repeat("a", 64)
	toDig := strings.Repeat("b", 64)

	cm := NewConfirmMarker(reqID, "op12345678", "0.60.0", "0.61.0", fromDig, toDig, idnID, now)
	dir := t.TempDir()
	if err := WriteConfirmMarker(dir, cm); err != nil {
		t.Fatalf("WriteConfirmMarker: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, Dir, ConfirmFile))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfirmMarker(raw)
	if err != nil {
		t.Fatalf("ParseConfirmMarker: %v", err)
	}
	if got != cm {
		t.Fatalf("got %+v, want %+v", got, cm)
	}
	if !got.Current(now.Add(5 * time.Minute)) {
		t.Fatal("expected confirm marker current at +5m")
	}
	if got.Current(now.Add(Lifetime)) {
		t.Fatal("expected confirm marker expired at +Lifetime")
	}
	bad := cm
	bad.FromDigest = "not-hex"
	if err := bad.Check(); err == nil {
		t.Fatal("invalid digest passed Check")
	}
	if err := RemoveConfirmMarker(dir); err != nil {
		t.Fatalf("RemoveConfirmMarker: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, Dir, ConfirmFile)); !os.IsNotExist(err) {
		t.Fatalf("expected confirm.json removed, got %v", err)
	}
}

func TestStagedReleaseFilesBounds(t *testing.T) {
	files := StagedReleaseFiles("0.61.0", "amd64")
	wantNames := map[string]bool{
		"SHA256SUMS":                   false,
		"SHA256SUMS.sigstore.json":     true,
		"release.json":                 false,
		"varlatchd-0.61.0-linux-amd64": false,
		"varlatch-0.61.0-linux-amd64":  false,
		"UNSIGNED":                     true,
	}
	if len(files) != len(wantNames) {
		t.Fatalf("got %d specs, want %d", len(files), len(wantNames))
	}
	for _, f := range files {
		opt, ok := wantNames[f.Name]
		if !ok {
			t.Fatalf("unexpected staged file %q", f.Name)
		}
		if f.Optional != opt {
			t.Fatalf("%s optional=%v, want %v", f.Name, f.Optional, opt)
		}
		if f.MaxBytes <= 0 {
			t.Fatalf("%s has non-positive MaxBytes %d", f.Name, f.MaxBytes)
		}
	}
}

// The waiver round-trips on an upgrade, is left out when false, and is
// refused on a rollback.
func TestContainerRequestWithoutOffsiteBackup(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	id := "upr_" + strings.Repeat("a", 26)
	up := NewContainerUpgradeRequest(id, "0.62.0", "stg_"+strings.Repeat("b", 26), "idn_"+strings.Repeat("c", 26), now)
	plain, err := json.Marshal(up)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "withoutOffsiteBackup") {
		t.Fatalf("a request without the waiver names it: %s", plain)
	}
	up.WithoutOffsiteBackup = true
	waived, _ := json.Marshal(up)
	got, err := ParseContainerRequest(waived)
	if err != nil || !got.WithoutOffsiteBackup {
		t.Fatalf("ParseContainerRequest(%s) = %+v, %v", waived, got, err)
	}
	rb := NewContainerRollbackRequest(id, "", "idn_"+strings.Repeat("c", 26), now)
	rb.WithoutOffsiteBackup = true
	if err := rb.Check(); err == nil {
		t.Fatal("a rollback with the waiver passed Check")
	}
}
