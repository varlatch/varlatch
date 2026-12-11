// SPDX-License-Identifier: Apache-2.0

package migrate

// ReadCredential is the read credential that checks the hosted copy of Go's
// final archive on a hosted-only installation (ADR-0040): its kind ("token",
// a Download Token; "key", the Archive Read Key) and its file, root's. The
// file is read when the check runs, and its content handed to varlatchd's run
// on standard input, never as an argument, never written or kept.
type ReadCredential struct {
	Kind string
	File string
}
