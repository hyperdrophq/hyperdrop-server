package metadb

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"testing"
)

// A free-name search tries numberedProbes numbered names, then random ones:
// with every numbered name held it stops at the first free random name.
func TestAFreeNameSearchIsBounded(t *testing.T) {
	t.Parallel()
	probes := 0
	name, err := firstFree(func(n int) string { return "ann-" + strconv.Itoa(n) }, func() string { return "ann-random" },
		func(name string) (bool, error) {
			probes++
			return name == "ann-random", nil
		})
	if err != nil || name != "ann-random" || probes != numberedProbes+1 {
		t.Fatalf("firstFree = %q, %v after %d probes; want ann-random after %d", name, err, probes, numberedProbes+1)
	}

	probes = 0
	_, err = firstFree(func(n int) string { return "x" }, func() string { return "x" }, func(string) (bool, error) {
		probes++
		return false, nil
	})
	if err == nil || probes != numberedProbes+randomProbes {
		t.Fatalf("every name held: %v after %d probes, want an error after %d", err, probes, numberedProbes+randomProbes)
	}

	stop := errors.New("store")
	if _, err := firstFree(func(n int) string { return "x" }, func() string { return "x" }, func(string) (bool, error) {
		return false, stop
	}); !errors.Is(err, stop) {
		t.Fatalf("a store error = %v", err)
	}
}

// randomSuffixedAnn matches the names activation gives one display name
// once its numbered names are held: the base and a random suffix.
var randomSuffixedAnn = regexp.MustCompile(`^ann-[0-9a-f]{6}$`)

// A thousand pushed people of one display name get, at activation, ann,
// ann-2 … ann-20 and then a random suffix each: every create probes at most
// numberedProbes numbered names, so naming them is linear in their number.
func TestAThousandDuplicateNamesActivateLinearly(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	const people = 1000
	for i := range people {
		f.push(t, fmt.Sprintf("ann%04d@acme.example", i), fmt.Sprintf("s-ann-%04d", i), "Ann")
	}
	a := f.activate(t, 0)
	if len(a.MadeNames) != people {
		t.Fatalf("activation made %d accounts, want %d", len(a.MadeNames), people)
	}
	numbered, random := map[string]bool{}, 0
	for _, name := range a.MadeNames {
		switch {
		case randomSuffixedAnn.MatchString(name):
			random++
		default:
			numbered[name] = true
		}
	}
	for n := 1; n <= numberedProbes; n++ {
		want := "ann"
		if n > 1 {
			want += "-" + strconv.Itoa(n)
		}
		if !numbered[want] {
			t.Fatalf("no account %s among the numbered %v", want, numbered)
		}
	}
	if len(numbered) != numberedProbes || random != people-numberedProbes {
		t.Fatalf("%d numbered and %d random names, want %d and %d", len(numbered), random, numberedProbes, people-numberedProbes)
	}
}

// A pushed group whose name and its numbered names are all held takes a
// random suffix.
func TestAPushedGroupNamePastTheNumbersTakesASuffix(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	for n := 1; n <= numberedProbes; n++ {
		name := "Sales"
		if n > 1 {
			name += " " + strconv.Itoa(n)
		}
		if _, err := f.db.CreateGroup(name, "boss", f.now); err != nil {
			t.Fatal(err)
		}
	}
	f.activate(t, 0)
	_, eff := f.pushGroup(t, "Sales")
	if len(eff.Groups) != 1 || !regexp.MustCompile(`^Sales [0-9a-f]{6}$`).MatchString(eff.Groups[0].Name) {
		t.Fatalf("the pushed group = %+v", eff.Groups)
	}
}
