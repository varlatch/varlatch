// SPDX-License-Identifier: Apache-2.0

package replica

import "fmt"

const (
	// MinSegmentBytes is the lowest rung on Decision 3's segment padding ladder (16 KiB).
	MinSegmentBytes int64 = 16 << 10
	// MaxSegmentPowerBytes is the top power-of-two rung on the segment ladder (16 MiB).
	MaxSegmentPowerBytes int64 = 16 << 20
	// SegmentStepBytes is the linear step above MaxSegmentPowerBytes (16 MiB).
	SegmentStepBytes int64 = 16 << 20
	// MinBaseBytes is the lowest rung on Decision 3's base padding ladder (1 MiB).
	MinBaseBytes int64 = 1 << 20
)

// PadSegment rounds unpaddedTotal up to Decision 3's segment ladder: powers of
// two from 16 KiB to 16 MiB, then multiples of 16 MiB, capped at MaxObjectBytes.
func PadSegment(unpaddedTotal int64) (int64, error) {
	if unpaddedTotal < 0 || unpaddedTotal > MaxObjectBytes {
		return 0, fmt.Errorf("%w: segment size %d out of range", ErrSize, unpaddedTotal)
	}
	for s := MinSegmentBytes; s <= MaxSegmentPowerBytes; s <<= 1 {
		if unpaddedTotal <= s {
			return s, nil
		}
	}
	rem := unpaddedTotal % SegmentStepBytes
	if rem == 0 {
		return unpaddedTotal, nil
	}
	padded := unpaddedTotal + (SegmentStepBytes - rem)
	if padded < unpaddedTotal || padded > MaxObjectBytes {
		return 0, fmt.Errorf("%w: padded segment size exceeds limit", ErrSize)
	}
	return padded, nil
}

// PadBase rounds unpaddedTotal up to Decision 3's base ladder:
// 2^k * {1, 1.25, 1.5, 1.75}, at least 1 MiB, capped at MaxObjectBytes.
func PadBase(unpaddedTotal int64) (int64, error) {
	if unpaddedTotal < 0 || unpaddedTotal > MaxObjectBytes {
		return 0, fmt.Errorf("%w: base size %d out of range", ErrSize, unpaddedTotal)
	}
	if unpaddedTotal <= MinBaseBytes {
		return MinBaseBytes, nil
	}
	for base := MinBaseBytes; ; base <<= 1 {
		quarter := base >> 2
		for mult := int64(4); mult <= 7; mult++ {
			cand := quarter * mult
			if unpaddedTotal <= cand {
				if cand > MaxObjectBytes {
					return 0, fmt.Errorf("%w: padded base size exceeds limit", ErrSize)
				}
				return cand, nil
			}
		}
		if base >= MaxObjectBytes {
			return 0, fmt.Errorf("%w: padded base size exceeds limit", ErrSize)
		}
	}
}
