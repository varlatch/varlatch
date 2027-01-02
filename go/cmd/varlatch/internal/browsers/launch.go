// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"time"
)

// Wait is how long a launch is watched (Decision 7): a launcher that
// fails to start, or exits nonzero within it, failed; one still running
// after it (a browser started cold) is left running and counts as opened;
// a zero exit within it is the usual case, the link handed to the running
// instance.
const Wait = 2 * time.Second

// Starter starts argv detached from the CLI (its standard streams the
// null device, its own process group on Unix, on Windows broken away from
// the CLI's job where that is allowed), with env as its environment. done
// receives the process's end: nil for a zero exit.
type Starter func(argv, env []string) (done <-chan error, err error)

// Launch runs argv with start under Decision 7's rule, and reports whether
// it counts as opened.
func Launch(start Starter, argv, env []string, wait time.Duration) bool {
	done, err := start(argv, env)
	if err != nil {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case err := <-done:
		return err == nil
	case <-timer.C:
		return true
	}
}

// LaunchArgs is Decision 7's fixed template: the launcher, the data
// directory, the profile when one is chosen, and the URL last, as
// --app=<url> in app mode. No shell ever reads it.
func LaunchArgs(inst Installation, profile string, app bool, url string) []string {
	argv := []string{inst.Launcher, "--user-data-dir=" + inst.DataDir}
	if profile != "" {
		argv = append(argv, "--profile-directory="+profile)
	}
	if app {
		return append(argv, "--app="+url)
	}
	return append(argv, url)
}

// SystemOpener is the command that opens url with the system's default
// handler on goos, never through a shell (a query's "&" would be a
// command separator to cmd.exe).
func SystemOpener(goos, url string) []string {
	switch goos {
	case "windows":
		return []string{"rundll32.exe", "url.dll,FileProtocolHandler", url}
	case "darwin":
		return []string{"open", url}
	}
	return []string{"xdg-open", url}
}

// retryWithoutBreakaway is the Windows launch's retry (Decision 7): the
// process is created breaking away from the CLI's job; when the job
// forbids that (denied), the same launch is made once more without it,
// and the browser then lives as long as that job.
func retryWithoutBreakaway(start func(breakaway bool) error, denied func(error) bool) error {
	err := start(true)
	if err != nil && denied(err) {
		err = start(false)
	}
	return err
}
