// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

const settingsWriterEnv = "VARLATCH_TEST_SETTINGS_WRITER"

// addServerChoice is one read-modify-write that adds a browsers.servers
// entry, as `varlatch browser set --server` does.
func addServerChoice(env Env, key string) error {
	return UpdateSettings(env, func(s jsjson.Object) (jsjson.Object, bool, error) {
		browsers, _ := s.Value("browsers").(jsjson.Object)
		servers, _ := browsers.Value("servers").(jsjson.Object)
		servers = servers.Set(key, jsjson.Object{{Key: "install", Value: "system"}})
		return s.Set("browsers", browsers.Set("servers", servers)), true, nil
	})
}

const writes = 25

// TestSettingsWriterChild is TestConcurrentSettingsWriters' other
// process: it adds its entries to the settings in the directory given.
func TestSettingsWriterChild(t *testing.T) {
	dir := os.Getenv(settingsWriterEnv)
	if dir == "" {
		t.Skip("the child of TestConcurrentSettingsWriters")
	}
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	id := os.Getenv(settingsWriterEnv + "_ID")
	for j := 0; j < writes; j++ {
		if err := addServerChoice(env, fmt.Sprintf("https://p%s-%d.example", id, j)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := RememberServerIfUnset("https://p"+id+".example", env); err != nil {
		t.Fatal(err)
	}
}

// TestConcurrentSettingsWriters: Go writers in several processes and
// goroutines at once (browser choices, the default server, and the
// remember-if-unset check-and-set) lose nothing: each read-modify-write
// holds settings.json.lock.
func TestConcurrentSettingsWriters(t *testing.T) {
	dir := t.TempDir()
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	if err := os.WriteFile(dir+"/settings.json", []byte(`{"keep":"me"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const processes, goroutines = 3, 4
	var children []*exec.Cmd
	for i := 0; i < processes; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSettingsWriterChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), settingsWriterEnv+"="+dir, settingsWriterEnv+"_ID="+strconv.Itoa(i))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		children = append(children, cmd)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	remembered := 0
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < writes; j++ {
				if err := addServerChoice(env, fmt.Sprintf("https://g%d-%d.example", g, j)); err != nil {
					t.Error(err)
					return
				}
			}
			set, err := RememberServerIfUnset(fmt.Sprintf("https://g%d.example", g), env)
			if err != nil {
				t.Error(err)
			}
			if set {
				mu.Lock()
				remembered++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	for _, c := range children {
		if err := c.Wait(); err != nil {
			t.Fatalf("a writer process: %v", err)
		}
	}
	settings, err := ReadSettings(env)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Value("keep") != "me" {
		t.Error("another key was lost")
	}
	if def, _ := settings.Value("defaultServer").(string); def == "" {
		t.Error("no default server remembered")
	}
	browsers, _ := settings.Value("browsers").(jsjson.Object)
	servers, _ := browsers.Value("servers").(jsjson.Object)
	if len(servers) != (processes+goroutines)*writes {
		t.Errorf("%d entries, want %d", len(servers), (processes+goroutines)*writes)
	}
	if remembered > 1 {
		t.Errorf("%d goroutines remembered a default server; at most one may", remembered)
	}
	if fi, err := os.Stat(dir + "/settings.json.lock"); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Errorf("lock file: %v %v", fi, err)
	}
}

// TestLockedWritesRefusedInsideAnAgentSafeRun: with the operator's store,
// no lock is taken and nothing is written.
func TestLockedWritesRefusedInsideAnAgentSafeRun(t *testing.T) {
	home := t.TempDir()
	env := mapEnv{"HOME": home, "USERPROFILE": home, AgentRunEnv: "run_1"}
	if err := addServerChoice(env, "https://a.example"); err == nil {
		t.Fatal("written inside an agent-safe run")
	}
	if _, err := os.Stat(home + "/.config/varlatch/settings.json.lock"); err == nil {
		t.Error("the lock file was created")
	}
}
