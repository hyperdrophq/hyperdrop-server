package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// endpoint is a SCIM endpoint that answers every request as a vendor's
// scene expects it answered: a read 200 with one resource, a create 201, a
// change 200 and a delete 204, each resource with a fresh id; refuse, when
// it returns a status, answers the request with that status instead. It
// records the Authorization value of every request.
type endpoint struct {
	mu     sync.Mutex
	auth   []string
	refuse func(r *http.Request) int
}

func (e *endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.auth = append(e.auth, r.Header.Get("Authorization"))
	e.mu.Unlock()
	if e.refuse != nil {
		if status := e.refuse(r); status != 0 {
			w.WriteHeader(status)
			fmt.Fprint(w, `{"detail":"refused"}`)
			return
		}
	}
	id := newID()
	w.Header().Set("Content-Type", "application/scim+json")
	switch r.Method {
	case http.MethodGet:
		fmt.Fprintf(w, `{"totalResults":1,"startIndex":1,"itemsPerPage":1,"Resources":[{"id":%q}]}`, id)
	case http.MethodPost:
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":%q}`, id)
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		fmt.Fprintf(w, `{"id":%q}`, id)
	}
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// lines decodes the JSON lines run printed.
func lines(t *testing.T, out *bytes.Buffer) []stepLine {
	t.Helper()
	var got []stepLine
	d := json.NewDecoder(out)
	for {
		var l stepLine
		if err := d.Decode(&l); errors.Is(err, io.EOF) {
			return got
		} else if err != nil {
			t.Fatal(err)
		}
		got = append(got, l)
	}
}

var initialArgs = []string{"-scene", "entra-initial", "-token", "hdscim_t",
	"-person", "ann,ann@example.com,2b8e4c1d-7f3a-4e6b-9c0d-1a2b3c4d5e6f,Ann Lee,ann@example.com",
	"-person", "bo,bo@example.com,5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b,Bo,bo@example.com",
	"-group", "Design & Research"}

func TestRunPassesWhenEveryStepIsAnsweredAsExpected(t *testing.T) {
	t.Parallel()
	e := &endpoint{}
	srv := httptest.NewServer(e)
	defer srv.Close()
	var out bytes.Buffer
	if err := run(context.Background(), append([]string{"-url", srv.URL + "/scim/v2"}, initialArgs...), &out, io.Discard); err != nil {
		t.Fatalf("run = %v", err)
	}
	got := lines(t, &out)
	// entra-initial: a lookup and a create per person, a lookup and a
	// create per group, and an add per group and person.
	want := []int{2, 2, 1, 1, 2}
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d: %+v", len(got), len(want), got)
	}
	for i, l := range got {
		if l.Scene != "entra-initial" || l.Step != i || !l.OK || l.Requests != want[i] || len(l.Statuses) != want[i] || l.Failed != nil {
			t.Fatalf("line %d = %+v", i, l)
		}
	}
	if got[1].Method != "POST" || got[1].Path != "/Users" || got[1].Statuses[0] != http.StatusCreated {
		t.Fatalf("the create's line = %+v", got[1])
	}
	for _, a := range e.auth {
		if a != "Bearer hdscim_t" {
			t.Fatalf("a request carried Authorization %q", a)
		}
	}
}

func TestRunFailsNamingTheStep(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(&endpoint{refuse: func(r *http.Request) int {
		if r.Method == http.MethodPost && r.URL.Path == "/scim/v2/Groups" {
			return http.StatusConflict
		}
		return 0
	}})
	defer srv.Close()
	var out bytes.Buffer
	err := run(context.Background(), append([]string{"-url", srv.URL + "/scim/v2"}, initialArgs...), &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "entra-initial step 3 (POST /Groups) was answered 409, want 201") {
		t.Fatalf("run = %v, want the failed step named", err)
	}
	var usage usageError
	if errors.As(err, &usage) {
		t.Fatal("a failed step reads as a flag error, which exits 2")
	}
	got := lines(t, &out)
	if len(got) < 4 || !got[2].OK || got[3].OK || len(got[3].Failed) != 1 ||
		got[3].Failed[0].Group != "Design & Research" || got[3].Failed[0].Status != http.StatusConflict ||
		got[3].Failed[0].Want != http.StatusCreated || !strings.Contains(got[3].Failed[0].Body, "refused") {
		t.Fatalf("the lines = %+v", got)
	}
}

func TestTheTokenGoesBareWithBare(t *testing.T) {
	t.Parallel()
	e := &endpoint{}
	srv := httptest.NewServer(e)
	defer srv.Close()
	err := run(context.Background(), []string{"-url", srv.URL + "/scim/v2", "-token", "hdscim_t", "-bare",
		"-scene", "okta-aiw-settings-save"}, io.Discard, io.Discard)
	if err != nil || len(e.auth) != 2 || e.auth[0] != "hdscim_t" {
		t.Fatalf("run = %v, Authorization %q", err, e.auth)
	}
}

func TestFlagsItCannotUse(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"no url":             {"-token", "t", "-scene", "entra-initial"},
		"a url with a query": {"-url", "https://x.example/scim/v2?a=1", "-token", "t", "-scene", "entra-initial"},
		"an ftp url":         {"-url", "ftp://x.example/scim/v2", "-token", "t", "-scene", "entra-initial"},
		"no token":           {"-url", "https://x.example/scim/v2", "-scene", "entra-initial"},
		"no such scene":      {"-url", "https://x.example/scim/v2", "-token", "t", "-scene", "nope"},
		"a short person": {"-url", "https://x.example/scim/v2", "-token", "t", "-scene", "entra-initial",
			"-person", "a,a@x.example,1,A"},
		"a person twice": {"-url", "https://x.example/scim/v2", "-token", "t", "-scene", "entra-initial",
			"-person", "a,a@x.example,1,A,a@x.example", "-person", "a,b@x.example,2,B,b@x.example"},
		"a group twice": {"-url", "https://x.example/scim/v2", "-token", "t", "-scene", "entra-initial",
			"-group", "G", "-group", "G"},
		"an argument": {"-url", "https://x.example/scim/v2", "-token", "t", "-scene", "entra-initial", "extra"},
	} {
		err := run(context.Background(), args, io.Discard, io.Discard)
		var usage usageError
		if !errors.As(err, &usage) {
			t.Errorf("%s: run = %v, want a flag error", name, err)
		}
	}
}
