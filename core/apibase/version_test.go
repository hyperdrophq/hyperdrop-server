package apibase

import "testing"

// The window is the servers compatwindow.Compatible accepts: one minor
// either side of a contract up to 1.5, two from 1.6 on but only one toward a
// server below 1.6, and from 1.10 two below and as many newer minors as the
// servers this tree knows serve, eight and from 1.20 nine, clamped at the first public contract and
// confined to the contract's own major.
func TestWindowOf(t *testing.T) {
	cases := []struct {
		expected, oldest string
		major, lo, hi    int
	}{
		{"1.2.4", "1.2", 1, 2, 3}, // clamped: nothing below the first public contract
		{"1.3.0", "1.2", 1, 2, 4},
		{"1.5.2", "1.2", 1, 4, 6},
		{"1.6.0", "1.0", 1, 5, 8}, // a 1.4 server refuses a 1.6 client by its own width
		{"1.8.0", "1.0", 1, 6, 10},
		{"1.9.0", "1.0", 1, 7, 11},
		{"1.10.0", "1.0", 1, 8, 18},
		{"1.19.0", "1.0", 1, 17, 28},
		{"2.0.0", "1.2", 2, 0, 9},  // a major never reaches into the last one
		{"2.3.0", "2.2", 2, 2, 12}, // a floor raised to drop a server line
	}
	for _, tc := range cases {
		major, lo, hi := windowOf(tc.expected, tc.oldest)
		if major != tc.major || lo != tc.lo || hi != tc.hi {
			t.Errorf("windowOf(%s, %s) = %d.%d..%d.%d, want %d.%d..%d.%d", tc.expected, tc.oldest,
				major, lo, major, hi, tc.major, tc.lo, tc.major, tc.hi)
		}
	}
}
