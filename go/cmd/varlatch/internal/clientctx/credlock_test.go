// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

const credWriterEnv = "VARLATCH_TEST_CRED_WRITER"

// bump is one compare-and-swap that moves the entry's token from
// "t<n>" to "t<n+1>", retrying when another writer won.
func bump(env Env) error {
	for {
		entry, err := LoadCredential("https://cas.example", env)
		if err != nil {
			return err
		}
		token := EntryToken(entry)
		n, _ := strconv.Atoi(token[1:])
		ok, err := CompareAndSwapCredential("https://cas.example", token, jsjson.Object{{Key: "token", Value: "t" + strconv.Itoa(n+1)}}, env)
		if err != nil || ok {
			return err
		}
	}
}

// TestCredentialWriterChild is TestCredentialsLockAcrossProcesses' other
// process.
func TestCredentialWriterChild(t *testing.T) {
	dir := os.Getenv(credWriterEnv)
	if dir == "" {
		t.Skip("the child of TestCredentialsLockAcrossProcesses")
	}
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	for j := 0; j < writes; j++ {
		if err := bump(env); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCredentialsLockAcrossProcesses: compare-and-swap writers in several
// processes and goroutines lose no increment, so no two of them ever held
// the lock at once; a writer that lost a race wrote nothing.
func TestCredentialsLockAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	if err := SaveCredential("https://cas.example", jsjson.Object{{Key: "token", Value: "t0"}}, env); err != nil {
		t.Fatal(err)
	}
	if err := SaveCredential("https://other.example", jsjson.Object{{Key: "token", Value: "keep"}}, env); err != nil {
		t.Fatal(err)
	}
	const processes, goroutines = 3, 3
	var children []*exec.Cmd
	var outputs [processes]bytes.Buffer
	for i := 0; i < processes; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCredentialWriterChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), credWriterEnv+"="+dir)
		cmd.Stdout, cmd.Stderr = &outputs[i], &outputs[i]
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		children = append(children, cmd)
	}
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < writes; j++ {
				if err := bump(env); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	for i, c := range children {
		if err := c.Wait(); err != nil {
			t.Fatalf("a writer process: %v\n%s", err, outputs[i].Bytes())
		}
	}
	entry, err := LoadCredential("https://cas.example", env)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := EntryToken(entry), fmt.Sprintf("t%d", (processes+goroutines)*writes); got != want {
		t.Fatalf("token %s, want %s", got, want)
	}
	if other, _ := LoadCredential("https://other.example", env); EntryToken(other) != "keep" {
		t.Error("another entry was lost")
	}
	if ok, err := CompareAndSwapCredential("https://cas.example", "t0", nil, env); ok || err != nil {
		t.Fatalf("a stale compare-and-swap wrote (%v, %v)", ok, err)
	}
}

// TestCredentialsLockRefusedInsideAnAgentSafeRun: no lock, no write.
func TestCredentialsLockRefusedInsideAnAgentSafeRun(t *testing.T) {
	home := t.TempDir()
	env := mapEnv{"HOME": home, "USERPROFILE": home, AgentRunEnv: "run_1"}
	if _, err := CompareAndSwapCredential("https://a.example", "", jsjson.Object{{Key: "token", Value: "x"}}, env); err == nil {
		t.Fatal("written inside an agent-safe run")
	}
	if _, err := os.Stat(home + "/.config/varlatch/credentials.json.lock"); err == nil {
		t.Error("the lock file was created")
	}
}
