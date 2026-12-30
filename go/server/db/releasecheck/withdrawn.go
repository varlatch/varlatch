// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/varlatch/varlatch/go/lib/release"
)

// withdrawnRelease is one entry of go/release/withdrawn.json: a published
// release that a later one passes over, so that installations before it
// never go through it (go/release/README.md, "A broken release").
type withdrawnRelease struct {
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// readWithdrawn reads withdrawn.json, refusing an unknown key, a version
// that is not a release's or is there twice, and an entry without a reason.
func readWithdrawn(path string) ([]withdrawnRelease, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var list []withdrawnRelease
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: more than one JSON value", path)
	}
	seen := map[string]bool{}
	for _, w := range list {
		switch {
		case !release.IsVersion(w.Version):
			return nil, fmt.Errorf("%s: %q is not a release version", path, w.Version)
		case seen[w.Version]:
			return nil, fmt.Errorf("%s names %s twice", path, w.Version)
		case strings.TrimSpace(w.Reason) == "":
			return nil, fmt.Errorf("%s gives no reason for %s", path, w.Version)
		}
		seen[w.Version] = true
	}
	return list, nil
}

// passedOver are the withdrawn releases after previous, oldest first: the
// ones this release's line leaves out.
func passedOver(list []withdrawnRelease, previous *release.Previous) []string {
	var out []string
	for _, w := range list {
		if previous != nil && semver.Compare("v"+w.Version, "v"+previous.Version) > 0 {
			out = append(out, w.Version)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return semver.Compare("v"+a, "v"+b) })
	return out
}

// checkPrevious holds the declaration's previous release against the
// release tags: it is the last one, or every one after it is withdrawn.
func checkPrevious(d release.Declaration, tags []string, list []withdrawnRelease) error {
	named := map[string]bool{}
	for _, w := range list {
		named["v"+w.Version] = true
	}
	if d.Previous != nil && named["v"+d.Previous.Version] {
		return fmt.Errorf("previous (%s) is withdrawn: name the last good release before it", previousName(d))
	}
	left := slices.DeleteFunc(newerReleases(tags, d.Previous), func(t string) bool { return named[t] })
	if len(left) > 0 {
		return fmt.Errorf("previous (%s) is not the last Go release: %s came after it; name it in previous", previousName(d), strings.Join(left, ", "))
	}
	return nil
}

// stepSum is an upgrade step as `releasecheck steps` writes it, to compare
// one release's steps with another's.
type stepSum struct {
	To             int64  `json:"to"`
	CompatibleFrom int64  `json:"compatibleFrom"`
	SQLSHA256      string `json:"sqlSHA256"`
}

func stepSums() []stepSum {
	out := []stepSum{}
	for _, st := range upgradeSteps() {
		sum := sha256.Sum256([]byte(st.SQL))
		out = append(out, stepSum{To: st.To, CompatibleFrom: st.CompatibleFrom, SQLSHA256: hex.EncodeToString(sum[:])})
	}
	return out
}

// notCarried is what a release passing over a withdrawn one (its
// declaration and its steps) does not keep of it. Installations that ran
// the withdrawn release have its schema steps, which never run again, and
// its database may not be newer than this release's; those that skip it
// must not miss its security floor or the launcher it needs.
func notCarried(d, withdrawn release.Declaration, withdrawnSteps []stepSum) []string {
	var problems []string
	if d.SchemaVersion < withdrawn.SchemaVersion {
		problems = append(problems, fmt.Sprintf("its schema is %d, this one's %d: a database it wrote would be refused", withdrawn.SchemaVersion, d.SchemaVersion))
	}
	// The steps after the older of the two previous releases' schemas. (A
	// release that passes one over names a previous.)
	from := withdrawn.SchemaVersion
	for _, p := range []*release.Previous{d.Previous, withdrawn.Previous} {
		if p != nil {
			from = min(from, p.SchemaVersion)
		}
	}
	at := func(steps []stepSum, to int64) *stepSum {
		if i := slices.IndexFunc(steps, func(s stepSum) bool { return s.To == to }); i >= 0 {
			return &steps[i]
		}
		return nil
	}
	ours := stepSums()
	for to := from + 1; to <= min(withdrawn.SchemaVersion, d.SchemaVersion); to++ {
		theirs, own := at(withdrawnSteps, to), at(ours, to)
		switch {
		case theirs == nil:
			problems = append(problems, fmt.Sprintf("its step to schema %d is not known (give its `releasecheck steps` with --steps)", to))
		case own == nil || *own != *theirs:
			problems = append(problems, fmt.Sprintf("the step to schema %d is not the one it ran: keep that step as it was, and change the schema in a new one", to))
		}
	}
	problems = append(problems, lower("securityFloor", d.SecurityFloor, withdrawn.SecurityFloor)...)
	return append(problems, lower("minimumLauncher", d.MinimumLauncher, withdrawn.MinimumLauncher)...)
}

func lower(name string, ours, theirs *string) []string {
	if theirs == nil {
		return nil
	}
	if ours == nil {
		return []string{fmt.Sprintf("it declares %s %s, this one none", name, *theirs)}
	}
	if order, ok := release.CompareVersions(*ours, *theirs); !ok || order < 0 {
		return []string{fmt.Sprintf("it declares %s %s, this one %s", name, *theirs, *ours)}
	}
	return nil
}
