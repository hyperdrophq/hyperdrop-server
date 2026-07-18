package provision

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The public-IPv4 predicate exists three times (here, server/main.go,
// PublicIPv4.swift) and can't share code — each copy runs the shared
// vectors in testdata/public-ipv4.json so a divergent edit fails its
// module's tests.
func TestIsPublicIPv4SharedVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "public-ipv4.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		IP     string `json:"ip"`
		Public bool   `json:"public"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty vector file")
	}
	for _, c := range cases {
		if got := IsPublicIPv4(c.IP); got != c.Public {
			t.Errorf("IsPublicIPv4(%q) = %v, want %v", c.IP, got, c.Public)
		}
	}
}
