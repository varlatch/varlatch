// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"regexp"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/cli"
)

// The installers ask no question where a coding agent runs them, by the
// variables the CLI knows agents by: one it learns must be in both.
func TestInstallersKnowTheAgents(t *testing.T) {
	for _, file := range []string{"../../install/install.sh", "../../install/install.ps1"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range cli.AgentMarkers {
			if !regexp.MustCompile(`["']?(\$\{)?\b` + marker + `(:-\})?["']`).Match(src) {
				t.Errorf("%s does not look at %s", file, marker)
			}
		}
	}
}
