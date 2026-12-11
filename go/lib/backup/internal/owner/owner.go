// SPDX-License-Identifier: Apache-2.0

// Package owner is the effective user the backup package's trusted reads
// compare a file's owner with. It is internal to lib/backup so that its
// tests, and the hosted package's, can read as root would without root.
package owner

import "os"

// EffectiveUID is this process's effective user ID (tests replace it).
var EffectiveUID = os.Geteuid
