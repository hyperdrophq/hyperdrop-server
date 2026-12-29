package randpass

import (
	"math"
	"strings"
	"testing"
)

func TestAdminPasswordShapeAndLength(t *testing.T) {
	pw, err := Admin()
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != AdminLength {
		t.Fatalf("length = %d, want %d", len(pw), AdminLength)
	}
	for _, r := range pw {
		if !strings.ContainsRune(Alphabet, r) {
			t.Fatalf("password %q holds %q, which is outside the alphabet", pw, r)
		}
	}
}

// The four excluded characters are the whole point of the alphabet: these get
// written on paper and read down a phone.
func TestTheLookalikesAreAbsent(t *testing.T) {
	if len(Alphabet) != 58 {
		t.Fatalf("alphabet is %d symbols, want 58", len(Alphabet))
	}
	for _, bad := range []string{"0", "O", "I", "l"} {
		if strings.Contains(Alphabet, bad) {
			t.Errorf("alphabet contains the lookalike %q", bad)
		}
	}
	// One of each confusable pair survives, so the alphabet is not merely
	// smaller than base62 by accident.
	for _, want := range []string{"1", "i", "o", "L"} {
		if !strings.Contains(Alphabet, want) {
			t.Errorf("alphabet is missing %q", want)
		}
	}
}

// 22 characters of base58 must clear the 128-bit convention a root-equivalent
// credential is expected to meet. Pinned as arithmetic so shortening the
// password later cannot quietly drop under it.
func TestAdminPasswordClearsOneHundredAndTwentyEightBits(t *testing.T) {
	bits := float64(AdminLength) * math.Log2(float64(len(Alphabet)))
	if bits < 128 {
		t.Fatalf("admin password carries %.1f bits, want at least 128", bits)
	}
}

// The test the original generator would have failed. `int(v) % 58` over a
// 0..255 byte made 24 symbols 1.25x likelier than the other 34; rejection
// sampling flattens that. A 1.25x skew over this sample is far outside the
// tolerance below, so this is a real guard rather than a formality.
func TestSymbolsAreDrawnUniformly(t *testing.T) {
	const draws = 200_000
	counts := map[rune]int{}
	for range draws / 20 {
		pw, err := Base58(20)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range pw {
			counts[r]++
		}
	}
	if len(counts) != len(Alphabet) {
		t.Fatalf("only %d of %d symbols ever appeared", len(counts), len(Alphabet))
	}
	expect := float64(draws) / float64(len(Alphabet))
	lo, hi := math.Inf(1), 0.0
	for _, c := range counts {
		lo = math.Min(lo, float64(c))
		hi = math.Max(hi, float64(c))
	}
	// The old bias put the extremes at a ratio of 1.25. Random noise at this
	// sample size keeps them within a few percent, so 1.15 separates the two
	// without being flaky.
	if ratio := hi / lo; ratio > 1.15 {
		t.Fatalf("most common symbol is %.3fx the least (expected about %.0f each): the draw is biased",
			ratio, expect)
	}
}

func TestZeroLengthIsRefusedRatherThanEmpty(t *testing.T) {
	if _, err := Base58(0); err == nil {
		t.Fatal("Base58(0) returned no error")
	}
}

func TestTwoPasswordsDiffer(t *testing.T) {
	a, err := Admin()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Admin()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two generated passwords are identical")
	}
}

func TestShareIsTwelveBase58Characters(t *testing.T) {
	p, err := Share()
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != ShareLength {
		t.Fatalf("%q is %d characters", p, len(p))
	}
	for _, r := range p {
		if !strings.ContainsRune(Alphabet, r) {
			t.Fatalf("%q holds %q, outside base58", p, r)
		}
	}
	q, err := Share()
	if err != nil {
		t.Fatal(err)
	}
	if q == p {
		t.Fatal("two passwords in a row are the same")
	}
}
