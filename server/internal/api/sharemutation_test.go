package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// What a share's View link opens is ONE question with four answers. The rule
// lives in one place now; these pin it there, so a fourth handler cannot
// implement three of the pairs and quietly skip the rest.

func TestLinkOpensAcceptsAtMostOneAnswer(t *testing.T) {
	for _, o := range []linkOpens{
		{},
		{Listing: true},
		{Entry: true},
		{Gallery: true},
		{Receive: true},
	} {
		if msg := o.refuse(); msg != "" {
			t.Errorf("%+v is one answer, refused with %q", o, msg)
		}
	}
}

func TestLinkOpensRefusesEveryConflictingPair(t *testing.T) {
	// Every pair of the four, since any two of them answer the same question.
	pairs := []struct {
		o    linkOpens
		says string
	}{
		{linkOpens{Gallery: true, Receive: true}, "never both"},
		{linkOpens{Listing: true, Receive: true}, "receive link"},
		{linkOpens{Entry: true, Receive: true}, "receive link"},
		{linkOpens{Gallery: true, Entry: true}, "gallery has no entry page"},
		{linkOpens{Listing: true, Gallery: true}, "gallery is not a file listing"},
		{linkOpens{Listing: true, Entry: true}, "page is not a file listing"},
	}
	for _, p := range pairs {
		msg := p.o.refuse()
		if msg == "" {
			t.Errorf("%+v gives two answers and was accepted", p.o)
			continue
		}
		if !strings.Contains(msg, p.says) {
			t.Errorf("%+v refused with %q, want it to mention %q", p.o, msg, p.says)
		}
	}
}

// Three answers at once is still a refusal, whichever pair is reported first.
func TestLinkOpensRefusesMoreThanTwo(t *testing.T) {
	if msg := (linkOpens{Listing: true, Entry: true, Gallery: true}).refuse(); msg == "" {
		t.Fatal("three answers were accepted")
	}
}

func TestRefuseOpensWritesTheBadRequest(t *testing.T) {
	w := httptest.NewRecorder()
	if !refuseOpens(w, linkOpens{Listing: true, Gallery: true}) {
		t.Fatal("a conflict must stop the handler")
	}
	if w.Code != 400 {
		t.Errorf("status = %d, want 400", w.Code)
	}
	ok := httptest.NewRecorder()
	if refuseOpens(ok, linkOpens{Gallery: true}) {
		t.Fatal("one answer must not stop the handler")
	}
	if ok.Code != 200 {
		t.Errorf("a non-refusal wrote status %d", ok.Code)
	}
}

// An empty password is "no password", not a bcrypt of the empty string: every
// caller stores "" to mean the share is open.
func TestHashPasswordLeavesAnEmptyOneEmpty(t *testing.T) {
	w := httptest.NewRecorder()
	hash, ok := hashPassword(w, "")
	if !ok || hash != "" {
		t.Fatalf("hash = %q ok = %v", hash, ok)
	}
	hash, ok = hashPassword(w, "hunter2")
	if !ok || hash == "" || hash == "hunter2" {
		t.Fatalf("a real password must hash, got %q", hash)
	}
}
