// SPDX-License-Identifier: Apache-2.0

package backup

// FileID is a file's identity when it was made: its device, inode, owner
// and, where the system records it (Linux statx), its birth time. A step
// that later removes the file at a recorded name removes it only when the
// name still leads to this file (Dir.RemoveSame). The birth time tells an
// inode reused after a crash from the file recorded; without one (another
// system, a file system without it, or a record written before it was
// kept) device, inode and owner alone decide, and a reused inode with the
// same owner is the residual case.
type FileID struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
	UID int    `json:"uid"`
	// Birth is the birth time in nanoseconds since the epoch, 0 when it is
	// not known.
	Birth int64 `json:"birth,omitempty"`
}

// Valid is whether id names a file (no inode is 0).
func (id FileID) Valid() bool { return id.Ino != 0 }

// Same is whether id and other are the same file: the same device, inode
// and owner, and the same birth time when both know one.
func (id FileID) Same(other FileID) bool {
	if id.Dev != other.Dev || id.Ino != other.Ino || id.UID != other.UID {
		return false
	}
	return id.Birth == 0 || other.Birth == 0 || id.Birth == other.Birth
}
