package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/store"
)

// domainAPI is a handler whose server has a real domain, so the origin split
// is live and /view is served from files.<domain>.
func domainAPI(t *testing.T, name string) http.Handler {
	t.Helper()
	dom, err := domain.Load(t.TempDir()+"/domain", "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := dom.Adopt(name); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return New(st, testUsers(t), "9.9.9", dom, nil)
}

// The password form is rendered IN PLACE on whichever origin the visitor
// reached, and a single-file share's links are /view and /download, both on the FILE
// origin. A relative action resolved there, where /unlock is pinned away and
// Misrouted 404s anything that is not a GET, so the correct password answered
// 404. Reported live on 2026-08-08.
func TestThePasswordFormPostsToTheAppOrigin(t *testing.T) {
	h := domainAPI(t, "drop.example.com")
	id := createProtectedShare(t, h, "s3cret")

	req := httptest.NewRequest("GET", "/view/"+id+"/whatever", nil)
	req.Host = "files.drop.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "Password required") {
		t.Fatalf("expected the password form, got %d: %.200s", rec.Code, body)
	}
	want := `action="https://drop.example.com/unlock/` + id + `"`
	if !strings.Contains(body, want) {
		t.Fatalf("form does not post to the app origin.\nwant %s\ngot: %s",
			want, formAction(body))
	}
}

// On the APP origin a relative action is already right, and an absolute one
// would only be noise.
func TestOnTheAppOriginTheFormStaysRelative(t *testing.T) {
	h := domainAPI(t, "drop.example.com")
	id := createProtectedShare(t, h, "s3cret")

	req := httptest.NewRequest("GET", "/share/"+id, nil)
	req.Host = "drop.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := formAction(rec.Body.String()); got != `action="/unlock/`+id+`"` {
		t.Fatalf("app-origin form action = %s, want the relative form", got)
	}
}

// A server with no domain has no split and no absolute host to name.
func TestWithoutADomainTheFormStaysRelative(t *testing.T) {
	h := newTestAPI(t)
	id := createProtectedShare(t, h, "s3cret")
	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if got := formAction(rec.Body.String()); got != `action="/unlock/`+id+`"` {
		t.Fatalf("no-domain form action = %s, want the relative form", got)
	}
}

func formAction(body string) string {
	i := strings.Index(body, `action="`)
	if i < 0 {
		return "(no form)"
	}
	rest := body[i:]
	j := strings.Index(rest[8:], `"`)
	return rest[:8+j+1]
}

// createProtectedShare makes a password-protected share and returns its id.
func createProtectedShare(t *testing.T, h http.Handler, pw string) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"secret","password":"`+pw+`"}`)
	if rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("create share: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &out)
	return out.ID
}
