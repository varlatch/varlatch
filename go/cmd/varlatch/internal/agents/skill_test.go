// SPDX-License-Identifier: Apache-2.0

package agents

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestSkillFilesCurrent is the staleness check of the embedded skill:
// skillfiles.gen.go holds skill/ exactly. After editing the skill, run
// `go generate ./cmd/varlatch/internal/agents` in go/.
func TestSkillFilesCurrent(t *testing.T) {
	const source = "skill"
	onDisk := map[string]string{}
	err := filepath.WalkDir(source, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(source, path)
		onDisk[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != len(skillFiles) {
		t.Fatalf("stale: the source has %d files, skillfiles.gen.go %d; run go generate", len(onDisk), len(skillFiles))
	}
	for _, f := range skillFiles {
		if onDisk[f.path] != f.content {
			t.Errorf("stale: %s differs from its source; run go generate", f.path)
		}
	}
}

// Every session of a coding agent loads the block, in every repository: what
// only some tasks need belongs in the skill.
func TestAgentsBlockStaysShort(t *testing.T) {
	if n := len(AgentsBlock()); n > 2048 {
		t.Errorf("the AGENTS.md block is %d bytes, over 2048: move steps to the skill", n)
	}
}

// Every task with Varlatch loads SKILL.md: what only some need belongs in
// references/.
func TestSkillIsShort(t *testing.T) {
	data, err := os.ReadFile("skill/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 7000 {
		t.Errorf("SKILL.md is %d bytes, over 7000: move what only some tasks need to a reference", len(data))
	}
}
