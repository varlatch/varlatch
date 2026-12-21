// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"strings"
	"unicode/utf16"
)

// batchCommandLine is the command line that makes cmd.exe run one batch
// file with these arguments and nothing else. Windows starts no .bat or
// .cmd file itself: CreateProcess hands it to cmd.exe, which reads the line
// by its own rules, so an argument quoted for a normal program could start
// another command (CVE-2024-27980). As Rust's standard library does since
// CVE-2024-24576, but refusing what it rewrites:
//
//   - an argument with any ASCII character not known to be plain is put in
//     double quotes, where cmd.exe takes & | < > ( ) ^ literally;
//   - a double quote is refused (errBatchArgument): \" would take cmd.exe
//     out of the quotes, and "" is one quote to some programs and the end
//     of the argument to others (CommandLineToArgvW, Go);
//   - so are "%", "!" and a line break: none has a form that is literal in
//     every batch file ("!" once the file turns delayed expansion on), and
//     %NAME% or !NAME! would put a variable of the run, a secret among
//     them, on a command line;
//   - so is a file whose path has one of % ! & ^: npm's shims read their own
//     directory back without quotes (npm/cmd-shim#45);
//   - /d runs no AutoRun command from the registry, /v:off is delayed
//     expansion off, and /s makes cmd.exe remove exactly the outer quotes.
//
// What a batch file itself does with a quoted argument stays its own: one
// that passes it on with CALL doubles a "^".
//
// It is here, not in a _windows file, so that its tests run everywhere.
func batchCommandLine(shell, file string, args []string) (string, error) {
	if strings.ContainsAny(file, "%!&^\"\r\n\x00") {
		return "", errBatchPath
	}
	var b strings.Builder
	b.WriteString(`"` + shell + `" /e:ON /v:OFF /d /s /c "`)
	b.WriteString(`"` + file + `"`)
	for _, arg := range args {
		if strings.ContainsAny(arg, "%!\"\r\n\x00") {
			return "", errBatchArgument
		}
		b.WriteByte(' ')
		appendBatchArgument(&b, arg)
	}
	b.WriteByte('"')
	if len(utf16.Encode([]rune(b.String()))) > maxBatchLine {
		return "", errBatchLength
	}
	return b.String(), nil
}

// appendBatchArgument writes one argument as the batch file, and the
// program it passes its arguments to, both read it.
func appendBatchArgument(b *strings.Builder, arg string) {
	quote := arg == "" || strings.HasSuffix(arg, `\`)
	for _, c := range arg {
		if !plainInBatch(c) {
			quote = true
			break
		}
	}
	if !quote {
		b.WriteString(arg)
		return
	}
	// Backslashes are literal except before a quote: those the argument
	// ends with are doubled, so the closing quote stays one.
	last := len(arg) - len(strings.TrimRight(arg, `\`))
	b.WriteString(`"` + arg + strings.Repeat(`\`, last) + `"`)
}

// plainInBatch reports whether cmd.exe gives the character no meaning
// outside quotes. Of ASCII, only those known to be plain; the control
// characters after it are quoted too.
func plainInBatch(c rune) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return true
	case c < 0x80:
		return strings.ContainsRune(`#$*+-./:?@\_`, c)
	}
	return c > 0x9f
}

// maxBatchLine is the longest line cmd.exe reads.
const maxBatchLine = 8191

var (
	errBatchArgument = errors.New(`it is a batch file, and an argument has a ", %, ! or a line break, which cannot be passed to one safely; start the program it runs directly, such as node`)
	errBatchPath     = errors.New("it is a batch file, and its path has a %, !, & or ^, which batch files do not read safely")
	errBatchLength   = errors.New("it is a batch file, and its arguments are longer than the 8191 characters Windows allows one")
	errBatchFolder   = errors.New("it is a batch file, and Windows runs none in a network folder (\\\\server\\share); map the folder to a drive letter")
)
