package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The JSON this package decodes without decodeRequest, each with why it is
// not a client's request body.
var lenientDecodes = map[string]string{
	"connectivity.go": "the names registry's availability answer, passed through to the client",
	"responselog.go":  "this server's own response, read back for the log",
}

// A JSON request body decoded leniently drops a field this server does not
// speak in silence, which is the one failure the version window cannot see:
// every request body goes through decodeRequest.
func TestEveryRequestBodyIsDecodedStrictly(t *testing.T) {
	decode := regexp.MustCompile(`json\.(Unmarshal|NewDecoder)\(`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n := len(decode.FindAllIndex(src, -1))
		if f == "api.go" {
			n-- // decodeRequest itself
		}
		if _, ok := lenientDecodes[f]; ok {
			continue
		}
		if n > 0 {
			t.Errorf("%s decodes JSON without decodeRequest (%d place(s)): decode request bodies with decodeRequest or decodeJSONBody", f, n)
		}
	}
}

func TestDecodeRequestRefusesUnknownFieldsAndTrailingData(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	if err := decodeRequest([]byte(`{"name":"a"}`), &dst); err != nil || dst.Name != "a" {
		t.Fatalf("known field: %v %+v", err, dst)
	}
	for _, body := range []string{`{"name":"a","pinned":true}`, `{"name":"a"} {}`, ``} {
		if err := decodeRequest([]byte(body), &dst); err == nil {
			t.Errorf("decodeRequest(%q) accepted", body)
		}
	}
}

// A request body carrying a field this server does not speak is a 400 that
// names the field, not a success that ignored it.
func TestAnUnknownFieldInARequestIsA400(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !decodeJSONBody(w, r, 1<<10, &dst) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/api/shares/x", strings.NewReader(`{"name":"a","pinned":true}`)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `does not know the field \"pinned\"`) {
		t.Fatalf("status = %d %s, want 400 naming the field", rec.Code, rec.Body)
	}
}
