// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// setup --backups hosted (pair.go): the pairing once varlatchd runs, the
// Pairing Code from a file or asked without echo (never kept), the first
// backup's hosted delivery reported, not a failure, while it is pending.

// pairingHost is the fake host with `varlatchd admin` taking standard
// input: pair writes the hosted-only selection into varlatchd.conf, as
// varlatchd does; a run reports its hosted delivery.
type pairingHost struct {
	*fakeHost
	stdins    [][]byte
	pairs     [][]string
	pairFails bool
	// connectExit, when not 0, is cloud connect's exit status.
	connectExit int
	hostedState string
	// hostedJSON, when set, is the run's whole "hosted" answer instead;
	// failRun makes the run exit 1 whatever it says.
	hostedJSON string
	failRun    bool
}

func (p *pairingHost) AdminIO(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if args[0] == "backup" && args[1] == "pair" || args[0] == "cloud" && args[1] == "connect" {
		p.adminCalls = append(p.adminCalls, strings.Join(args, " "))
		p.stdins, p.pairs = append(p.stdins, append([]byte{}, stdin...)), append(p.pairs, args)
		if !p.active {
			return nil, errors.New("varlatchd is not running")
		}
		if p.pairFails {
			return nil, errors.New("setup: varlatchd admin backup pair: exit status 1 the Pairing Code is wrong, expired or used")
		}
		if args[0] == "cloud" && p.connectExit != 0 {
			return nil, fmt.Errorf("setup: varlatchd admin cloud connect: %w Offline monitoring not on: its reason", exitStatus(p.connectExit))
		}
		conf := p.Path(ConfigFile)
		raw, _ := os.ReadFile(conf)
		if !strings.Contains(string(raw), "backup_destination") {
			raw = append(raw, []byte("backup_destinations_file = /etc/varlatch/backup-destinations.json\nbackup_destination = hosted\n")...)
			os.WriteFile(conf, raw, 0o640)
		}
		return []byte("Paired with the hosted backup service at https://backup.varlatch.com (credential generation 1).\n"), nil
	}
	if args[0] == "backup" && args[1] == "run" {
		out, err := p.fakeHost.Admin(ctx, args...)
		if err != nil {
			return nil, err
		}
		state := p.hostedState
		if state == "" {
			state = "delivered"
		}
		hostedJSON := fmt.Sprintf(`[{"destination":"hosted","named":true,"state":%q,"recorded":true}]`, state)
		if p.hostedJSON != "" {
			hostedJSON = p.hostedJSON
		}
		out = []byte(strings.Replace(string(out), `"removed":[]`, `"removed":[],"hosted":`+hostedJSON, 1))
		if state != "delivered" || p.failRun {
			// The hosted-only run exits 1 while its delivery is pending.
			return out, errors.New("setup: varlatchd admin backup run: exit status 1")
		}
		return out, nil
	}
	return p.fakeHost.Admin(ctx, args...)
}

func pairingCodeFile(t *testing.T) (string, string) {
	t.Helper()
	code := "vlbp_" + strings.Repeat("c", 26)
	path := filepath.Join(t.TempDir(), "code")
	os.WriteFile(path, []byte(code+"\n"), 0o600)
	return path, code
}

func TestHostedSetupNonInteractive(t *testing.T) {
	skipOffUnix(t)
	h := &pairingHost{fakeHost: newFakeHost(t), hostedState: "pending"}
	said, out := &recorder{}, t.TempDir()
	o := options(h.fakeHost, said, out)
	o.Host = h
	file, code := pairingCodeFile(t)
	o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file}
	if err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.pairs) != 1 || !slices.Equal(h.pairs[0], []string{"backup", "pair", "--endpoint", "https://backup.varlatch.com"}) || string(h.stdins[0]) != code+"\n" {
		t.Fatalf("pair %q %q", h.pairs, h.stdins)
	}
	// Paired before the first backup, after varlatchd is ready.
	pi := slices.IndexFunc(h.adminCalls, func(c string) bool { return strings.HasPrefix(c, "backup pair") })
	ri := slices.IndexFunc(h.adminCalls, func(c string) bool { return strings.HasPrefix(c, "backup run") })
	if pi < 0 || ri < pi {
		t.Fatalf("order %q", h.adminCalls)
	}
	text := strings.Join(said.lines, "\n")
	if !strings.Contains(text, "its hosted delivery (hosted) is pending") || !strings.Contains(text, "Paired with the hosted backup service") {
		t.Fatalf("said %q", said.lines)
	}
	// The code is in no file setup wrote; the journal keeps the file's path.
	journal, _ := os.ReadFile(h.Path(Journal))
	if !strings.Contains(string(journal), file) {
		t.Fatalf("journal %s", journal)
	}
	filepath.Walk(h.root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), code) {
				t.Errorf("%s holds the Pairing Code", p)
			}
		}
		return nil
	})
	// A rerun pairs no more, and keeps varlatchd.conf as pair wrote it,
	// without saying it differs.
	said.lines = nil
	if err := Run(context.Background(), o); err != nil || len(h.pairs) != 1 {
		t.Fatalf("rerun: %v, %d pairings", err, len(h.pairs))
	}
	if slices.ContainsFunc(said.lines, func(s string) bool { return strings.Contains(s, "Kept "+ConfigFile) }) {
		t.Fatalf("said %q", said.lines)
	}
}

// The code of the portal's Add a server connects everything, with no
// backup of its own: setup makes the first one.
func TestHostedSetupTakesTheConnectCode(t *testing.T) {
	skipOffUnix(t)
	h := &pairingHost{fakeHost: newFakeHost(t)}
	o := options(h.fakeHost, &recorder{}, t.TempDir())
	o.Host = h
	code := "vlcc_" + strings.Repeat("a", 43) + strings.Repeat("b", 43)
	file := filepath.Join(t.TempDir(), "code")
	os.WriteFile(file, []byte(code+"\n"), 0o600)
	o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file}
	if err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.pairs) != 1 || !slices.Equal(h.pairs[0], []string{"cloud", "connect", "--no-backup", "--endpoint", "https://backup.varlatch.com"}) || string(h.stdins[0]) != code+"\n" {
		t.Fatalf("pair %q %q", h.pairs, h.stdins)
	}
	if h.backups != 1 {
		t.Fatalf("%d backups", h.backups)
	}
	// The default service, spelled another way, is still the default.
	spelled := &pairingHost{fakeHost: newFakeHost(t)}
	o = options(spelled.fakeHost, &recorder{}, t.TempDir())
	o.Host = spelled
	o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file, HostedEndpoint: "https://Backup.varlatch.com:443/"}
	if err := Run(context.Background(), o); err != nil || len(spelled.pairs) != 1 || !slices.Equal(spelled.pairs[0], h.pairs[0]) {
		t.Fatalf("the default service spelled another way: %v %q", err, spelled.pairs)
	}
	// Another service's code never reaches the default watcher.
	other := &pairingHost{fakeHost: newFakeHost(t)}
	o = options(other.fakeHost, &recorder{}, t.TempDir())
	o.Host = other
	o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file, HostedEndpoint: "https://backup.example.com"}
	if err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "--watcher-endpoint") || len(other.pairs) != 0 {
		t.Fatalf("another service: %v %q", err, other.pairs)
	}
	if raw := withoutSelection([]byte("a = b\nwatcher = on\nwatcher_endpoint = x\nwatcher_credential_file = y\n")); string(raw) != "a = b\n" {
		t.Fatalf("%q", raw)
	}
}

// A part of Varlatch Cloud that is refused does not keep setup from the first
// backup; backups that are not connected do.
func TestHostedSetupGoesOnWithBackupsOnly(t *testing.T) {
	skipOffUnix(t)
	for status, backups := range map[int]int{exitBackupsOnly: 1, 1: 0} {
		h, said := &pairingHost{fakeHost: newFakeHost(t), connectExit: status}, &recorder{}
		o := options(h.fakeHost, said, t.TempDir())
		o.Host = h
		file := filepath.Join(t.TempDir(), "code")
		os.WriteFile(file, []byte("vlcc_"+strings.Repeat("a", 43)+strings.Repeat("b", 43)), 0o600)
		o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file}
		err := Run(context.Background(), o)
		if (err == nil) != (backups == 1) || h.backups != backups {
			t.Fatalf("exit %d: %v, %d backups", status, err, h.backups)
		}
		if backups == 1 && !strings.Contains(strings.Join(said.lines, "\n"), "Offline monitoring not on: its reason") {
			t.Fatalf("not said: %q", said.lines)
		}
	}
}

type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

func TestHostedSetupAsksForTheCode(t *testing.T) {
	skipOffUnix(t)
	h := &pairingHost{fakeHost: newFakeHost(t)}
	code := "vlbp_" + strings.Repeat("a", 26)
	ask := &fakeAsker{confirm: true, secret: func(q string) []byte {
		if strings.Contains(q, "Pairing Code") {
			return []byte(code)
		}
		return pasteFrom(h.fakeHost)(q)
	}}
	o := Options{Host: h, Ask: ask, Say: (&recorder{}).say, Given: Answers{Ingress: Localhost, Backups: "hosted", HostedEndpoint: "https://backup.example.net",
		ArchiveStore: "https://s3.example.net,r1,archives"}, ShowKeys: func([]byte, []byte) error { return nil },
		ShowLink: func(string, string) error { return nil }, AdminWait: 0, PollEvery: 1}
	o.AdminWait = 1e9
	if err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.pairs) != 1 || !slices.Equal(h.pairs[0], []string{"backup", "pair", "--endpoint", "https://backup.example.net", "--archive-store", "https://s3.example.net,r1,archives"}) ||
		string(h.stdins[0]) != code+"\n" {
		t.Fatalf("%q %q", h.pairs, h.stdins)
	}
	if !slices.ContainsFunc(ask.asked, func(q string) bool { return strings.Contains(q, "Add a server") && strings.Contains(q, "not shown") }) {
		t.Fatalf("asked %q", ask.asked)
	}
}

func TestHostedSetupRefusals(t *testing.T) {
	skipOffUnix(t)
	// Without a terminal and no code file: refused before anything.
	h := &pairingHost{fakeHost: newFakeHost(t)}
	o := options(h.fakeHost, &recorder{}, t.TempDir())
	o.Host = h
	o.Given = Answers{Ingress: Localhost, Backups: "hosted"}
	if err := Run(context.Background(), o); !errors.Is(err, ErrNotAnswered) || !strings.Contains(err.Error(), "--pairing-code-file") {
		t.Fatalf("%v", err)
	}
	if _, ok := h.users[User]; ok {
		t.Fatal("the user was made")
	}
	for name, a := range map[string]Answers{
		"an http endpoint":     {Ingress: Localhost, Backups: "hosted", PairingCodeFile: "/c", HostedEndpoint: "http://backup.example.net"},
		"a relative code":      {Ingress: Localhost, Backups: "hosted", PairingCodeFile: "code"},
		"a bad archive store":  {Ingress: Localhost, Backups: "hosted", PairingCodeFile: "/c", ArchiveStore: "https://s3.example.net,r1"},
		"hosted answers alone": {Ingress: Localhost, Backups: "host", PairingCodeFile: "/c"},
		"another value":        {Ingress: Localhost, Backups: "cloud"},
	} {
		h := &pairingHost{fakeHost: newFakeHost(t)}
		o := options(h.fakeHost, &recorder{}, t.TempDir())
		o.Host, o.Given = h, a
		if err := Run(context.Background(), o); err == nil || errors.Is(err, ErrNotAnswered) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused code: setup stops, and says to run it again.
	h2 := &pairingHost{fakeHost: newFakeHost(t), pairFails: true}
	o2 := options(h2.fakeHost, &recorder{}, t.TempDir())
	file, _ := pairingCodeFile(t)
	o2.Host, o2.Given = h2, Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file}
	if err := Run(context.Background(), o2); err == nil || !strings.Contains(err.Error(), "run setup again") || h2.backups != 0 {
		t.Fatalf("%v (%d backups)", err, h2.backups)
	}
}

func TestBucketAndHostedSetup(t *testing.T) {
	skipOffUnix(t)
	h := &pairingHost{fakeHost: newFakeHost(t)}
	o := options(h.fakeHost, &recorder{}, t.TempDir())
	file, _ := pairingCodeFile(t)
	o.Host, o.Given = h, Answers{Ingress: Localhost, Backups: "hosted,bucket", BackupDestinationsFile: "/etc/varlatch/destinations.json", PairingCodeFile: file}
	// The bucket's delivery is still required.
	if err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "not delivered to the bucket") {
		t.Fatalf("%v", err)
	}
	conf, _ := os.ReadFile(h.Path(ConfigFile))
	if !strings.Contains(string(conf), "backup_destination = offsite") || len(h.pairs) != 1 {
		t.Fatalf("config:\n%s\npairs %q", conf, h.pairs)
	}
	var j JournalDoc
	if raw, _ := os.ReadFile(h.Path(Journal)); !strings.Contains(string(raw), `"bucket,hosted"`) {
		t.Fatalf("journal %s %v", raw, j)
	}
}

// A first backup whose run exited with an error is setup's done step only
// when its named hosted delivery is recorded and delivered or still under
// way, so the daemon follows it up. A run that printed its answer but failed
// otherwise (a status record that could not be written: no hosted delivery
// yet; a delivery not recorded; one that ended) fails the step, and a rerun
// runs the backup again.
func TestHostedSetupFirstBackupErrorNeedsADurableDelivery(t *testing.T) {
	skipOffUnix(t)
	for name, hostedJSON := range map[string]string{
		"no hosted delivery": `[]`,
		"not recorded":       `[{"destination":"hosted","named":true,"state":"queued","error":"disk full"}]`,
		"ended":              `[{"destination":"hosted","named":true,"state":"refused","recorded":true}]`,
		"additional only":    `[{"destination":"other","named":false,"state":"pending","recorded":true}]`,
	} {
		t.Run(name, func(t *testing.T) {
			h := &pairingHost{fakeHost: newFakeHost(t), hostedState: "pending", hostedJSON: hostedJSON, failRun: true}
			said, out := &recorder{}, t.TempDir()
			o := options(h.fakeHost, said, out)
			o.Host = h
			file, _ := pairingCodeFile(t)
			o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file}
			if err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "did not complete") {
				t.Fatalf("a failed run counted as the first backup: %v", err)
			}
			if raw, _ := os.ReadFile(h.Path(Journal)); strings.Contains(string(raw), `"backup":`) {
				t.Fatalf("the backup step was marked done: %s", raw)
			}
			// The rerun runs the backup again; recorded and under way now.
			h.hostedJSON = ""
			runs := h.backups
			if err := Run(context.Background(), o); err != nil {
				t.Fatalf("rerun: %v", err)
			}
			if h.backups != runs+1 {
				t.Fatalf("the rerun made %d backups", h.backups-runs)
			}
		})
	}
}

// A first backup whose hosted destination needs pairing again (its Delivery
// Credential refused during the run) is never setup's done step, though its
// record is written and queued: varlatchd does not follow it up until it is
// paired again. The error says so, and so for an additional hosted
// destination whose run exited 0.
func TestHostedSetupFirstBackupRefusesPairAgain(t *testing.T) {
	skipOffUnix(t)
	for name, tc := range map[string]struct {
		json    string
		failRun bool
		says    string
	}{
		"named":      {`[{"destination":"hosted","named":true,"state":"queued","error":"invalid_credential: pair again: sudo varlatch admin backup pair","recorded":true,"pairAgain":true}]`, true, "was not delivered"},
		"additional": {`[{"destination":"hosted","named":false,"state":"queued","recorded":true,"pairAgain":true}]`, false, "was not delivered"},
		// Confirmed, then the Delivery Report refused.
		"delivered": {`[{"destination":"hosted","named":true,"state":"delivered","recorded":true,"pairAgain":true}]`, false, "was delivered to the hosted backup service, but its delivery report was not accepted"},
	} {
		t.Run(name, func(t *testing.T) {
			h := &pairingHost{fakeHost: newFakeHost(t), hostedJSON: tc.json, failRun: tc.failRun}
			said, out := &recorder{}, t.TempDir()
			o := options(h.fakeHost, said, out)
			o.Host = h
			file, _ := pairingCodeFile(t)
			o.Given = Answers{Ingress: Localhost, Backups: "hosted", PairingCodeFile: file}
			err := Run(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), "pair again") || !strings.Contains(err.Error(), "--name hosted") || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("a run whose destination needs pairing again counted as the first backup: %v", err)
			}
			if raw, _ := os.ReadFile(h.Path(Journal)); strings.Contains(string(raw), `"backup":`) {
				t.Fatalf("the backup step was marked done: %s", raw)
			}
		})
	}
	// followedUp alone refuses it too.
	if followedUp([]hostedRun{{Destination: "hosted", Named: true, State: "queued", Recorded: true, PairAgain: true}}) {
		t.Fatal("followedUp took a destination that needs pairing again")
	}
}
