package api

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
)

// fillAfter is a request body that reports the disk full once after bytes
// have been read from it, in the reading goroutine, as another writer
// filling the disk mid-body would.
type fillAfter struct {
	r     io.Reader
	after int
	seen  int
	fill  func()
}

func (f *fillAfter) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	f.seen += n
	if f.fill != nil && f.seen >= f.after {
		f.fill()
		f.fill = nil
	}
	return n, err
}

// A commit-time quota refusal tells a stranger as little as the check
// before the body does.
func TestAnInboxQuotaRefusalAtCommitNamesNothing(t *testing.T) {
	b := testBackend(t)
	h := New(b, "test", testDomain(t), nil)
	token := seedUser(t, b.DB, "bob")
	quota := int64(1000)
	if _, err := b.DB.UpdateUser("bob", metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	id := createShareAs(t, h, token, `{"name":"inbox","receive":true}`)
	// The quota drops while the body is arriving, past the check before it.
	body := &fillAfter{r: strings.NewReader(strings.Repeat("x", 500)), after: 1, fill: func() {
		low := int64(100)
		if _, err := b.DB.UpdateUser("bob", metadb.Settings{QuotaBytes: &low}); err != nil {
			t.Error(err)
		}
	}}
	req := httptest.NewRequest("PUT", "/receive/"+id+"/files/a.bin", body)
	req.ContentLength = 500
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 507 || errCode(t, rec.Body.String()) != "quota" || strings.ContainsAny(rec.Body.String(), "0123456789") {
		t.Fatalf("a quota refused at commit = %d %s", rec.Code, rec.Body)
	}
}
