// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"errors"
	"math"
	"testing"
)

func TestPadSegmentBoundaries(t *testing.T) {
	type tc struct {
		in      int64
		want    int64
		wantErr bool
	}
	cases := []tc{
		{in: -1, wantErr: true},
		{in: math.MinInt64, wantErr: true},
		{in: 0, want: 16 << 10},
		{in: 1, want: 16 << 10},
		{in: (16 << 10) - 1, want: 16 << 10},
		{in: 16 << 10, want: 16 << 10},
		{in: (16 << 10) + 1, want: 32 << 10},
	}
	// Every power-of-two rung from 32 KiB through 16 MiB at rung-1, rung, rung+1.
	for rung := int64(32 << 10); rung <= 16<<20; rung <<= 1 {
		next := rung << 1
		if rung == 16<<20 {
			next = 32 << 20
		}
		cases = append(cases,
			tc{in: rung - 1, want: rung},
			tc{in: rung, want: rung},
			tc{in: rung + 1, want: next},
		)
	}
	// Linear 16 MiB steps above 16 MiB and top boundary.
	cases = append(cases,
		tc{in: (32 << 20) - 1, want: 32 << 20},
		tc{in: 32 << 20, want: 32 << 20},
		tc{in: (32 << 20) + 1, want: 48 << 20},
		tc{in: (48 << 20) - 1, want: 48 << 20},
		tc{in: 48 << 20, want: 48 << 20},
		tc{in: (48 << 20) + 1, want: 64 << 20},
		tc{in: MaxObjectBytes - (16 << 20), want: MaxObjectBytes - (16 << 20)},
		tc{in: MaxObjectBytes - (16 << 20) + 1, want: MaxObjectBytes},
		tc{in: MaxObjectBytes - 1, want: MaxObjectBytes},
		tc{in: MaxObjectBytes, want: MaxObjectBytes},
		tc{in: MaxObjectBytes + 1, wantErr: true},
		tc{in: math.MaxInt64, wantErr: true},
	)

	for _, c := range cases {
		got, err := PadSegment(c.in)
		if c.wantErr {
			if !errors.Is(err, ErrSize) {
				t.Errorf("PadSegment(%d) err = %v, want ErrSize", c.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("PadSegment(%d) unexpected err: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("PadSegment(%d) = %d, want %d", c.in, got, c.want)
		}
		if got < c.in {
			t.Errorf("PadSegment(%d) = %d < input", c.in, got)
		}
		again, err := PadSegment(got)
		if err != nil || again != got {
			t.Errorf("PadSegment not idempotent at %d: (%d, %v)", got, again, err)
		}
	}
}

func TestPadBaseBoundaries(t *testing.T) {
	type tc struct {
		in      int64
		want    int64
		wantErr bool
	}
	cases := []tc{
		{in: -1, wantErr: true},
		{in: math.MinInt64, wantErr: true},
		{in: 0, want: 1 << 20},
		{in: 1, want: 1 << 20},
		{in: (1 << 20) - 1, want: 1 << 20},
		{in: 1 << 20, want: 1 << 20},
		{in: (1 << 20) + 1, want: 5 << 18}, // 1.25 MiB
	}
	// Check every 2^k * {1, 1.25, 1.5, 1.75} rung across several octaves up to 32 GiB.
	for _, base := range []int64{1 << 20, 2 << 20, 4 << 20, 64 << 20, 1 << 30, 32 << 30} {
		q := base >> 2
		rungs := []int64{q * 4, q * 5, q * 6, q * 7, base << 1}
		for i := range 4 {
			r := rungs[i]
			next := rungs[i+1]
			cases = append(cases,
				tc{in: r - 1, want: r},
				tc{in: r, want: r},
				tc{in: r + 1, want: next},
			)
		}
	}
	// Top boundary at MaxObjectBytes (64 GiB = 2^6 GiB * 1.0).
	cases = append(cases,
		tc{in: MaxObjectBytes - 1, want: MaxObjectBytes},
		tc{in: MaxObjectBytes, want: MaxObjectBytes},
		tc{in: MaxObjectBytes + 1, wantErr: true},
		tc{in: math.MaxInt64, wantErr: true},
	)

	for _, c := range cases {
		got, err := PadBase(c.in)
		if c.wantErr {
			if !errors.Is(err, ErrSize) {
				t.Errorf("PadBase(%d) err = %v, want ErrSize", c.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("PadBase(%d) unexpected err: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("PadBase(%d) = %d, want %d", c.in, got, c.want)
		}
		if got < c.in {
			t.Errorf("PadBase(%d) = %d < input", c.in, got)
		}
		// Decision 3: base padding leaks size to within 25% once at or above 1 MiB.
		if c.in >= MinBaseBytes && float64(got)/float64(c.in) > 1.25 {
			t.Errorf("PadBase(%d) = %d exceeds 1.25x ratio", c.in, got)
		}
		again, err := PadBase(got)
		if err != nil || again != got {
			t.Errorf("PadBase not idempotent at %d: (%d, %v)", got, again, err)
		}
	}
}
