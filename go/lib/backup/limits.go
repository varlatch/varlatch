// SPDX-License-Identifier: Apache-2.0

package backup

// MaxFileBytes is the real upper bound of an archive file (ADR-0040):
// MaxBytes of plaintext, the compression's growth when the data does not
// compress, the 40-byte header and the 16-byte tag. A download whose size is
// not known from a local record is refused above it.
const MaxFileBytes = MaxBytes + maxGrowth + header2Bytes + gcmTagSize
