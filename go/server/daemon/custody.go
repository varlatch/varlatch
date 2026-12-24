// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

// The key custody host commands (cli.ts, ADR-0011, ADR-0035 D9):
//
//	varlatchd admin kek verify [--file <kek-file>]
//	varlatchd admin kek export [--file <kek-file>] [--out <blob.json>]
//	varlatchd admin kek restore --in <blob.json> --out <kek-file>
//	varlatchd admin kek split --shares <n> --threshold <k> [--file <kek-file>]
//	varlatchd admin kek combine --out <kek-file> [--share <share>]...
//	varlatchd admin kek protect --tpm
//	varlatchd admin custody attest --key root-kek|backup-key --method passphrase-escrow|shamir-split|copy
//	varlatchd admin custody status
//
// kek works on key files and reads the installation's canary from the
// database read-only, so it runs in the caller's process with or without
// a daemon, and on a fresh host before the database is restored (restore
// and combine then warn that the key was not checked). custody attest
// writes an audit event, through the socket or offline like every writing
// command; custody status reads them, read-only. As in the TypeScript CLI,
// kek and custody attest are refused during maintenance, and custody
// status is not. A passphrase comes from --passphrase-file, then
// VARLATCH_KEK_PASSPHRASE, then the terminal without echo.

const (
	kekUsage     = "Usage: varlatchd admin kek <verify | export | restore | split | combine | relabel | rotate | promote | protect>"
	custodyUsage = "Usage: varlatchd admin custody attest --key root-kek|backup-key --method passphrase-escrow|shamir-split|copy | custody status"
)

// kekArgs are a kek command's flags: each valued flag's last value, and
// every --share.
type kekArgs struct {
	values map[string]string
	shares []string
}

func parseKekArgs(rest []string) (kekArgs, string) {
	a := kekArgs{values: map[string]string{}}
	valued := map[string]bool{"--file": true, "--out": true, "--in": true, "--shares": true, "--threshold": true, "--share": true, "--passphrase-file": true}
	for i := 0; i < len(rest); i++ {
		f := rest[i]
		if !valued[f] {
			return a, "kek: unknown argument " + f
		}
		if i+1 >= len(rest) {
			return a, "kek: " + f + " needs a value"
		}
		if f == "--share" {
			a.shares = append(a.shares, rest[i+1])
		} else {
			a.values[f] = rest[i+1]
		}
		i++
	}
	return a, ""
}

// escrowPathRefusal refuses --out at one of a protected installation's own
// key files (managedKeyPath).
const escrowPathRefusal = "Use a separate escrow path outside the installation for --out."

// runKek runs `admin kek ...` in this process.
func runKek(cfg *config.Config, rest []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintln(stderr, msg)
		return ExitFailure
	}
	if len(rest) == 0 {
		return fail(kekUsage)
	}
	if maintenance.Open(cfg.DataDir, nil).Isolated() {
		return fail("varlatchd admin kek: " + MaintenanceRefusal)
	}
	a, msg := parseKekArgs(rest[1:])
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	if out := a.values["--out"]; cfg.KeyProtection != nil && out != "" && managedKeyPath(cfg, out) {
		return fail(escrowPathRefusal)
	}
	keyFile := func() ([]byte, error) {
		path := a.values["--file"]
		if path == "" {
			path = cfg.RootKEKFile
		}
		raw, err := preread.ReadKey(path)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		k, err := envelope.ParseRootKEK(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s does not contain a 32-byte KEK", path)
		}
		return k, nil
	}
	passphrase := func(prompt string, confirm bool) (string, error) {
		if p := a.values["--passphrase-file"]; p != "" {
			raw, err := os.ReadFile(p)
			if err != nil {
				return "", err
			}
			s := string(raw)
			s = strings.TrimSuffix(s, "\n")
			return strings.TrimSuffix(s, "\r"), nil
		}
		if p := os.Getenv("VARLATCH_KEK_PASSPHRASE"); p != "" {
			return p, nil
		}
		first, ok, err := readHidden(prompt, stderr)
		if !ok {
			return "", errors.New("No TTY: supply the passphrase via --passphrase-file or VARLATCH_KEK_PASSPHRASE")
		}
		if err != nil {
			return "", err
		}
		if confirm {
			again, _, err := readHidden("Confirm passphrase: ", stderr)
			if err != nil {
				return "", err
			}
			if again != first {
				return "", errors.New("Passphrases do not match.")
			}
		}
		return first, nil
	}
	writeKey := func(path string, key []byte) error {
		return writePrivate(path, []byte(hex.EncodeToString(key)+"\n"))
	}
	// verifyRecovered checks a recovered key against the installation's
	// canary and every root_kek_versions canary (ADR-0066 1b/1d: restoring a
	// lost pending/aborting root-kek-next or a retired key for an old archive);
	// a fresh host gets a warning. It refuses to overwrite the configured
	// active root_kek_file with a non-active version (P3-d).
	verifyRecovered := func(key []byte, label, outPath string) error {
		inst, err := installationCanary(cfg)
		if err != nil || inst.id == "" {
			fmt.Fprintf(stderr, "WARNING: could not reach the database to verify the %s against the installation canary. Run `admin kek verify` once the database is restored.\n", label)
			return nil
		}
		check := checkKey(key, inst)
		if check.active {
			fmt.Fprintf(stdout, "%s verified against the installation canary.\n", label)
			return nil
		}
		if vc := check.version; vc != nil {
			if vc.state != "active" {
				if sameFilePath(outPath, cfg.RootKEKFile) {
					return fmt.Errorf("refusing to overwrite the configured active Root KEK file (%s) with non-active Root KEK version %d (%s); write to a different path (for example root-kek-next or a restore path)", cfg.RootKEKFile, vc.version, vc.state)
				}
				fmt.Fprintf(stderr, "WARNING: %s matches non-active Root KEK version %d (%s), not the installation's active Root KEK.\n", label, vc.version, vc.state)
			}
			fmt.Fprintf(stdout, "%s verified against Root KEK version %d (%s).\n", label, vc.version, vc.state)
			return nil
		}
		if check.incomplete != nil {
			return fmt.Errorf("The %s could not be checked against every Root KEK version of this installation (%s); refusing to write it.", label, check.incomplete)
		}
		return fmt.Errorf("The %s does not match this installation's canary; refusing to write it.", label)
	}

	switch rest[0] {
	case "verify":
		key, err := keyFile()
		if err != nil {
			return fail(err.Error())
		}
		defer clear(key)
		inst, err := installationCanary(cfg)
		if err != nil {
			return fail(err.Error())
		}
		if inst.id == "" {
			return fail("KEK verification failed: the installation is not initialized, so there is nothing to check the key against.")
		}
		check := checkKey(key, inst)
		if check.active {
			fmt.Fprintln(stdout, "KEK backup matches this installation.")
			return ExitOK
		}
		if vc := check.version; vc != nil {
			fmt.Fprintf(stdout, "KEK backup matches Root KEK version %d (%s) for this installation.\n", vc.version, vc.state)
			return ExitOK
		}
		// The one positive mismatch: the file holds a key, every canary
		// was read and decoded, and the key fails authentication against
		// all of them. Every other failure (unreadable file, no key in it,
		// a row not read or decoded, a malformed canary) exits 1.
		if check.incomplete != nil {
			return fail(fmt.Sprintf("KEK verification incomplete: %s. This says nothing about the key: fix the cause and run the check again.", check.incomplete))
		}
		fmt.Fprintln(stderr, KeyMismatchLine)
		return ExitKeyMismatch
	case "export":
		key, err := keyFile()
		if err != nil {
			return fail(err.Error())
		}
		defer clear(key)
		p, err := passphrase("Escrow passphrase (min 12 chars): ", true)
		if err != nil {
			return fail(err.Error())
		}
		blob, err := custody.Export(key, p)
		if err != nil {
			return fail(err.Error())
		}
		b, err := json.MarshalIndent(blob, "", "  ")
		if err != nil {
			return fail(err.Error())
		}
		b = append(b, '\n')
		if out := a.values["--out"]; out != "" {
			if err := writePrivate(out, b); err != nil {
				return fail(err.Error())
			}
			fmt.Fprintf(stdout, "Escrow blob written to %s.\n", out)
		} else {
			_, _ = stdout.Write(b)
		}
		fmt.Fprintln(stderr, "The blob is safe to store anywhere (even with database backups); only the passphrase must be custodied separately. Losing the passphrase makes the blob useless.")
	case "restore":
		in, out := a.values["--in"], a.values["--out"]
		if in == "" || out == "" {
			return fail("Usage: admin kek restore --in <blob.json> --out <kek-file>")
		}
		raw, err := os.ReadFile(in)
		if err != nil {
			return fail(err.Error())
		}
		blob, err := custody.ParseBlob(raw)
		if err != nil {
			return fail(err.Error())
		}
		p, err := passphrase("Escrow passphrase: ", false)
		if err != nil {
			return fail(err.Error())
		}
		key, err := custody.Restore(blob, p)
		if err != nil {
			return fail(err.Error())
		}
		defer clear(key)
		if err := verifyRecovered(key, "restored KEK", out); err != nil {
			return fail(err.Error())
		}
		if err := writeKey(out, key); err != nil {
			return fail(err.Error())
		}
		fmt.Fprintf(stdout, "KEK written to %s (mode 0600).\n", out)
	case "split":
		n, errN := strconv.Atoi(a.values["--shares"])
		k, errK := strconv.Atoi(a.values["--threshold"])
		if errN != nil || errK != nil {
			return fail("Usage: admin kek split --shares <n> --threshold <k> [--file <kek-file>]")
		}
		key, err := keyFile()
		if err != nil {
			return fail(err.Error())
		}
		defer clear(key)
		shares, fp, err := custody.Split(key, n, k)
		if err != nil {
			return fail(err.Error())
		}
		fmt.Fprintf(stderr, "Any %d of these %d shares reconstruct the KEK; fewer reveal nothing.\nGive each share to a different custodian; never store two together.\nSplit fingerprint: %s\n\n", k, n, fp)
		for _, s := range shares {
			fmt.Fprintln(stdout, s)
		}
	case "combine":
		out := a.values["--out"]
		if out == "" {
			return fail("Usage: admin kek combine --out <kek-file> [--share <s>]...")
		}
		shares := a.shares
		if len(shares) == 0 {
			sc := bufio.NewScanner(stdin)
			for sc.Scan() {
				if l := strings.TrimSpace(sc.Text()); l != "" {
					shares = append(shares, l)
				}
			}
		}
		if len(shares) == 0 {
			return fail("Provide shares via --share flags or one per line on stdin.")
		}
		key, err := custody.Combine(shares)
		if err != nil {
			return fail(err.Error())
		}
		defer clear(key)
		if err := verifyRecovered(key, "combined KEK", out); err != nil {
			return fail(err.Error())
		}
		if err := writeKey(out, key); err != nil {
			return fail(err.Error())
		}
		fmt.Fprintf(stdout, "KEK written to %s (mode 0600).\n", out)
	default:
		return fail(kekUsage)
	}
	return ExitOK
}

// writePrivate writes a key file or an escrow blob: a temporary file of
// mode 0600 in the same directory, synced, renamed over path, and the
// directory synced. An existing file is replaced, never rewritten in
// place: it never holds the key with its old mode, and a crash leaves
// either the old file or the new one, never a truncated one.
func writePrivate(path string, data []byte) (err error) {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, "."+base+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return backup.SyncDir(dir)
}

// custodyArgs checks `admin custody`'s arguments: the key and method of an
// attestation, or "" for status.
func custodyArgs(rest []string) (key, method, msg string) {
	if len(rest) == 1 && rest[0] == "status" {
		return "", "", ""
	}
	if len(rest) == 0 || rest[0] != "attest" {
		return "", "", custodyUsage
	}
	for i := 1; i < len(rest); i += 2 {
		if i+1 >= len(rest) {
			return "", "", custodyUsage
		}
		switch rest[i] {
		case "--key":
			key = rest[i+1]
		case "--method":
			method = rest[i+1]
		default:
			return "", "", custodyUsage
		}
	}
	return key, method, ""
}

// runCustodyStatus is `admin custody status`, read-only.
func runCustodyStatus(cfg *config.Config, stdout, stderr io.Writer) int {
	conn, err := openReadOnly(cfg)
	if err == nil && conn == nil {
		err = errors.New("Installation is not initialized")
	}
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin custody status: %s\n", err.Error())
		return ExitFailure
	}
	defer conn.Close()
	st, err := custody.StatusOf(context.Background(), conn)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin custody status: %s\n", err.Error())
		return ExitFailure
	}
	b, err := json.Marshal(st)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin custody status: %s\n", err.Error())
		return ExitFailure
	}
	fmt.Fprintln(stdout, string(b))
	return ExitOK
}

// runCustodyAttest is `admin custody attest`, in the daemon or offline.
func runCustodyAttest(ctx context.Context, env *hostEnv, rest []string, stdout, stderr io.Writer) int {
	key, method, msg := custodyArgs(rest)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	a, err := custody.Attest(ctx, env.store, key, method)
	if err != nil {
		fmt.Fprintf(stderr, "varlatchd admin custody attest: %s\n", err.Error())
		return ExitFailure
	}
	b, _ := json.Marshal(a)
	fmt.Fprintln(stdout, string(b))
	return ExitOK
}

// openReadOnly opens the data directory's database read-only; nil without
// one, so nothing is created.
func openReadOnly(cfg *config.Config) (*sql.DB, error) {
	return openReadOnlyWith(cfg, "mode=ro")
}

// openReadOnlyWith is openReadOnly with the URI parameters params.
func openReadOnlyWith(cfg *config.Config, params string) (*sql.DB, error) {
	path := cfg.DatabasePath()
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var b strings.Builder
	b.WriteString("file:")
	for i := 0; i < len(path); i++ {
		switch c := path[i]; c {
		case '%', '?', '#':
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return sql.Open("sqlite", b.String()+"?"+params)
}

type versionCanary struct {
	version int64
	state   string
	canary  envelope.Envelope
}

type canaryOf struct {
	id       string
	canary   envelope.Envelope
	versions []versionCanary
	// incomplete is set when a root_kek_versions row could not be read,
	// scanned or decoded: a key that opens no canary then says nothing
	// about the key, since the row left out may be the one it opens.
	incomplete error
}

// rootKEKVersionsSchema is the schema version that added root_kek_versions.
const rootKEKVersionsSchema = 10

// installationCanary reads the installation, its active canary, and every
// version canary in root_kek_versions (when the table exists: a schema older
// than ADR-0066 has none), read-only; an empty id when there is no database
// or no installation yet. An installation that cannot be read is an error;
// a version row that cannot be read, scanned or decoded sets incomplete.
func installationCanary(cfg *config.Config) (canaryOf, error) {
	conn, err := openReadOnly(cfg)
	if err != nil || conn == nil {
		return canaryOf{}, err
	}
	defer conn.Close()
	var c canaryOf
	var raw string
	switch err := conn.QueryRow("SELECT id, kek_canary FROM installation LIMIT 1").Scan(&c.id, &raw); {
	case errors.Is(err, sql.ErrNoRows):
		return canaryOf{}, nil
	case err != nil:
		return canaryOf{}, fmt.Errorf("the installation's database cannot be read: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), &c.canary); err != nil {
		return canaryOf{}, fmt.Errorf("the installation's canary is not an envelope: %w", err)
	}
	var tables int
	if err := conn.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'root_kek_versions'").Scan(&tables); err != nil {
		c.incomplete = fmt.Errorf("the Root KEK versions cannot be read: %w", err)
		return c, nil
	}
	if tables == 0 {
		// Only a schema older than 10 (ADR-0066) has no such table; on a
		// newer one it was lost, and a retired key would look wrong.
		var schema int
		if err := conn.QueryRow("SELECT version FROM schema_version WHERE singleton = 1").Scan(&schema); err != nil {
			c.incomplete = fmt.Errorf("the Root KEK versions table is missing and the schema version cannot be read: %w", err)
		} else if schema >= rootKEKVersionsSchema {
			c.incomplete = fmt.Errorf("the Root KEK versions table is missing from a schema %d database", schema)
		}
		return c, nil
	}
	rows, err := conn.Query("SELECT version, state, canary FROM root_kek_versions ORDER BY version")
	if err != nil {
		c.incomplete = fmt.Errorf("the Root KEK versions cannot be read: %w", err)
		return c, nil
	}
	defer rows.Close()
	var problems []error
	have := map[int64]bool{}
	scanFailed := false
	for rows.Next() {
		var vc versionCanary
		var vraw string
		if err := rows.Scan(&vc.version, &vc.state, &vraw); err != nil {
			problems = append(problems, fmt.Errorf("a Root KEK version row cannot be read: %w", err))
			scanFailed = true
			continue
		}
		have[vc.version] = true
		if err := json.Unmarshal([]byte(vraw), &vc.canary); err != nil {
			problems = append(problems, fmt.Errorf("the canary of Root KEK version %d is not an envelope: %w", vc.version, err))
			continue
		}
		c.versions = append(c.versions, vc)
	}
	if err := rows.Err(); err != nil {
		problems = append(problems, fmt.Errorf("the Root KEK versions cannot be read: %w", err))
	}
	// Every version up to the installation's own has a row (an aborted
	// version's row is deleted, and its number is used again): a missing
	// one is a key this check cannot recognize.
	var current int64
	if err := conn.QueryRow("SELECT root_kek_version FROM installation LIMIT 1").Scan(&current); err != nil {
		problems = append(problems, fmt.Errorf("the installation's Root KEK version cannot be read: %w", err))
	} else if !scanFailed {
		for v := int64(1); v <= current; v++ {
			if !have[v] {
				problems = append(problems, fmt.Errorf("the row of Root KEK version %d is missing", v))
			}
		}
	}
	c.incomplete = joinProblems(problems)
	return c, nil
}

// keyCheck is a key checked against every canary of an installation.
type keyCheck struct {
	active  bool           // the key opens the installation's canary
	version *versionCanary // else the root_kek_versions row it opens, if any
	// incomplete is set when some canary could not be checked at all (a
	// row not read, or a malformed envelope); without a match, the check
	// then says nothing about the key.
	incomplete error
}

// matched reports whether the key opened a canary.
func (k keyCheck) matched() bool { return k.active || k.version != nil }

// checkKey checks key against the installation's canary and each version
// canary, telling a key that fails authentication (a different key) from a
// canary that cannot be checked (a malformed envelope).
func checkKey(key []byte, inst canaryOf) keyCheck {
	problems := []error{inst.incomplete}
	open := func(canary envelope.Envelope, what string) bool {
		_, err := envelope.Open(key, canary, envelope.KEKCanaryContext(inst.id))
		switch {
		case err == nil:
			return true
		case !errors.Is(err, envelope.ErrDecrypt):
			problems = append(problems, fmt.Errorf("%s cannot be checked: %w", what, err))
		case len(envelope.NodeBase64(canary.Ciphertext)) != envelope.KeySize:
			// A canary seals a key: a ciphertext of any other length (empty
			// or truncated) fails authentication for every key, the right
			// one too, so it says nothing about this key.
			problems = append(problems, fmt.Errorf("%s cannot be checked: its ciphertext is not a key's length", what))
		}
		return false
	}
	if open(inst.canary, "the installation's canary") {
		return keyCheck{active: true}
	}
	for i := range inst.versions {
		vc := &inst.versions[i]
		if open(vc.canary, fmt.Sprintf("the canary of Root KEK version %d", vc.version)) {
			return keyCheck{version: vc}
		}
	}
	return keyCheck{incomplete: joinProblems(problems)}
}

// joinProblems joins the non-nil errors into one line; nil when none.
func joinProblems(errs []error) error {
	var msgs []string
	for _, err := range errs {
		if err != nil {
			msgs = append(msgs, err.Error())
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return errors.New(strings.Join(msgs, "; "))
}

func sameFilePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if stA, errA := os.Stat(a); errA == nil {
		if stB, errB := os.Stat(b); errB == nil && os.SameFile(stA, stB) {
			return true
		}
	}
	canA, okA := canonicalPath(a)
	canB, okB := canonicalPath(b)
	if okA && okB {
		return canA == canB
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB)
}

// canonicalPath resolves a path component by component, expanding symlinks
// before applying "..", so missing files (the lost-key case), dangling
// symlinks, and paths such as link/../root-kek through a symlink into the keys
// directory resolve as the OS would.
func canonicalPath(p string) (string, bool) {
	if p == "" {
		return "", false
	}
	splitRaw := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool {
			return r == '/' || r == os.PathSeparator
		})
	}
	var cur string
	var pending []string
	if filepath.IsAbs(p) {
		vol := filepath.VolumeName(p)
		cur = vol + string(os.PathSeparator)
		pending = splitRaw(p[len(vol):])
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", false
		}
		if rwd, err := filepath.EvalSymlinks(wd); err == nil {
			wd = rwd
		}
		cur = wd
		pending = splitRaw(p)
	}
	const maxExpansions = 40
	expansions := 0
	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, comp)
		if info, err := os.Lstat(next); err == nil && info.Mode()&os.ModeSymlink != 0 {
			expansions++
			if expansions > maxExpansions {
				return "", false
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", false
			}
			tVol := filepath.VolumeName(target)
			if filepath.IsAbs(target) {
				cur = tVol + string(os.PathSeparator)
			}
			tParts := splitRaw(target[len(tVol):])
			pending = append(tParts, pending...)
			continue
		}
		cur = next
	}
	return filepath.Clean(cur), true
}
