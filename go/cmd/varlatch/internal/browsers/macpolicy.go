// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// macPolicyScript asks Core Foundation whether the preferences domain
// given as its argument has a forced (managed) UserDataDir, as Chromium
// reads it: CFPreferencesAppValueIsForced. It runs under osascript's
// JavaScript and its Objective-C bridge, so the CLI stays built without
// cgo. A forced value is a managed policy whatever it holds.
const macPolicyScript = `ObjC.import("Foundation");
function run(argv) {
  const forced = $.CFPreferencesAppValueIsForced($("UserDataDir"), $(argv[0]));
  return forced === false ? "free" : forced === true ? "forced" : "unknown";
}`

// errPolicyAnswer is an answer of the script that is neither word.
var errPolicyAnswer = errors.New("the preferences check gave no answer")

// readMacPolicy runs the script with osascript (program), and reads its
// answer: true for forced, an error when it cannot tell.
func readMacPolicy(program, domain string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, "-l", "JavaScript", "-e", macPolicyScript, domain).Output()
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(out)) {
	case "forced":
		return true, nil
	case "free":
		return false, nil
	}
	return false, errPolicyAnswer
}
