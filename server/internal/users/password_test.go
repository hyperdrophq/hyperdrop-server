package users

import (
	"math"
	"strings"
	"testing"
)

func TestGeneratedPasswordShape(t *testing.T) {
	pw := GeneratePassword()
	if len(pw) != 16 {
		t.Fatalf("length = %d, want 16", len(pw))
	}
	for _, r := range pw {
		if !strings.ContainsRune(passwordAlphabet, r) {
			t.Fatalf("password %q holds %q, outside the alphabet", pw, r)
		}
	}
}

// These four are excluded because a generated password gets written on paper
// and read down a phone.
func TestAlphabetExcludesLookalikes(t *testing.T) {
	if len(passwordAlphabet) != 58 {
		t.Fatalf("alphabet is %d symbols, want 58", len(passwordAlphabet))
	}
	for _, bad := range []string{"0", "O", "I", "l"} {
		if strings.Contains(passwordAlphabet, bad) {
			t.Errorf("alphabet contains the lookalike %q", bad)
		}
	}
}

// The test the previous generator would have failed. `int(v) % 58` over a
// 0..255 byte made 24 symbols 1.25x likelier than the other 34 (256 % 58 = 24).
// Measured on the old code, the extremes sat at a ratio of about 1.32 for this
// sample; rejection sampling brings it near 1.07, so 1.15 separates them
// without being flaky.
func TestGeneratedPasswordsAreUniform(t *testing.T) {
	const draws = 200_000
	counts := map[rune]int{}
	for range draws / 16 {
		for _, r := range GeneratePassword() {
			counts[r]++
		}
	}
	if len(counts) != len(passwordAlphabet) {
		t.Fatalf("only %d of %d symbols ever appeared", len(counts), len(passwordAlphabet))
	}
	lo, hi := math.Inf(1), 0.0
	for _, c := range counts {
		lo = math.Min(lo, float64(c))
		hi = math.Max(hi, float64(c))
	}
	if ratio := hi / lo; ratio > 1.15 {
		t.Fatalf("most common symbol is %.3fx the least: the draw is biased", ratio)
	}
}

func TestTwoGeneratedPasswordsDiffer(t *testing.T) {
	// Assigned first: a linter reads f() == f() as a comparison of identical
	// expressions, which is exactly wrong for a random generator.
	a, b := GeneratePassword(), GeneratePassword()
	if a == b {
		t.Fatal("two generated passwords are identical")
	}
}
