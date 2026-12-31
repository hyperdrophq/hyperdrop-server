package scim

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The server decodes every request body strictly (package api's
// decodeRequest, pinned by its strictdecode_test.go), a SCIM body excepted:
// this package reads one tolerantly, and only in the files named here, each
// with the reason the exception is made. The SCIM endpoint's own files in
// package api decode no JSON: they hand the bytes to this package.
var statedException = map[string]string{
	"decode.go": "RFC 7643 § 3.1 and RFC 7644 § 3.3: a service provider ignores attributes it does not know; bounded by scim.MaxBody",
	"patch.go":  "RFC 7643 § 3.1 and RFC 7644 § 3.3: a service provider ignores attributes it does not know; bounded by scim.MaxBody",
}

var jsonDecodeCall = regexp.MustCompile(`json\.(Unmarshal|NewDecoder)\(`)

// decodingFiles is the non-test Go files matching glob that decode JSON.
func decodingFiles(t *testing.T, glob string) []string {
	t.Helper()
	files, err := filepath.Glob(glob)
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources match %s: %v", glob, err)
	}
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if jsonDecodeCall.Match(src) {
			out = append(out, f)
		}
	}
	return out
}

func TestSCIMBodiesAreTheStatedException(t *testing.T) {
	t.Parallel()
	found := decodingFiles(t, "*.go")
	if len(found) == 0 {
		t.Fatal("this package decodes no JSON: the stated exception names nothing")
	}
	for _, f := range found {
		if reason := statedException[f]; reason == "" {
			t.Errorf("%s decodes JSON outside the stated exception: read through decode.go's helpers", f)
		}
	}
	for f, reason := range statedException {
		if !strings.Contains(reason, "MaxBody") {
			t.Errorf("%s: the exception's reason %q does not name its bound", f, reason)
		}
	}
	if api := decodingFiles(t, filepath.Join("..", "api", "scim*.go")); len(api) > 0 {
		t.Errorf("the endpoint decodes JSON itself in %v: hand the bytes to package scim", api)
	}
}
