package api

import "testing"

func TestParseLoad1(t *testing.T) {
	if v := parseLoad1([]byte("1.42 0.58 0.59 2/345 6789")); v != 1.42 {
		t.Fatalf("load1 = %v", v)
	}
	if v := parseLoad1([]byte("")); v != 0 {
		t.Fatalf("empty = %v", v)
	}
}
