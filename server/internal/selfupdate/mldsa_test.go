package selfupdate

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/updatenotice"
)

// Each answer the ML-DSA signature's address can give: one that cannot be
// had, for whatever reason, does not hold the update, and one that came is
// held to the release.
func TestTheSecondSignatureOfADownload(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const name = "hyperdrop-server-1.1.1-linux-amd64.gz"
	sign := func(statement []byte) []byte {
		raw, err := pqsig.Sign(key, pqsig.ServerBinary, statement)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	replaced := func(st []byte, from, to string) []byte {
		return pqsig.File(sign(bytes.Replace(st, []byte(from), []byte(to), 1)))
	}
	for _, c := range []struct {
		name    string
		answer  func(st []byte) []byte // the file published; nil: none
		down    bool
		refused bool
	}{
		{name: "404"},
		{name: "500", down: true},
		{name: "good", answer: func(st []byte) []byte { return pqsig.File(sign(st)) }},
		{name: "another version's", answer: func(st []byte) []byte { return replaced(st, "1.1.1", "1.1.0") }, refused: true},
		{name: "another architecture's", answer: func(st []byte) []byte { return replaced(st, "amd64", "arm64") }, refused: true},
		{name: "an HTML page", answer: func([]byte) []byte { return []byte("<!doctype html>\n") }, refused: true},
		{name: "a huge page", answer: func([]byte) []byte { return bytes.Repeat([]byte("x"), 100<<10) }, refused: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, "1.1.0")
			r.keysMLDSA = []string{pqsig.PublicKey(key)}
			r.publish("1.1.1", "2026-11-02", releaseKey)
			if c.down {
				r.site.setDown(name + pqsig.Suffix)
			}
			var want []byte
			if c.answer != nil {
				sig := r.site.file(name + ".sig")
				file := c.answer(sig[:bytes.LastIndex(sig, []byte("signature "))])
				r.site.setFile(name+pqsig.Suffix, file)
				if !c.refused {
					if want, err = pqsig.ParseFile(file); err != nil {
						t.Fatal(err)
					}
				}
			}
			checker := r.checker()
			err := checker.Check(context.Background())
			if c.refused {
				if err == nil || len(r.staged) != 0 || checker.Facts().SelfUpdate != updatenotice.Failed {
					t.Fatalf("not refused: %v, %d staged", err, len(r.staged))
				}
				return
			}
			if err != nil || len(r.staged) != 1 || !bytes.Equal(r.stagedMLDSA[0], want) {
				t.Fatalf("%v, %d staged", err, len(r.staged))
			}
		})
	}
}

// A server that stops while the signature is on its way has not failed the
// release: its next start installs it.
func TestStoppingDuringTheSecondSignatureHoldsNothingBack(t *testing.T) {
	r := newRig(t, "1.1.0")
	r.publish("1.1.1", "2026-11-02", releaseKey)
	ctx, stop := context.WithCancel(context.Background())
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if strings.HasSuffix(q.URL.Path, pqsig.Suffix) {
			stop()
			<-q.Context().Done()
			return
		}
		r.site.ServeHTTP(w, q)
	}))
	defer front.Close()
	checker := r.checker()
	checker.cfg.Base = front.URL + "/"
	if err := checker.Check(ctx); !errors.Is(err, context.Canceled) || len(r.staged) != 0 {
		t.Fatalf("stopped: %v, %d staged", err, len(r.staged))
	}
	if err := r.checker().Check(context.Background()); err != nil || len(r.staged) != 1 {
		t.Fatalf("the next start: %v, %d staged", err, len(r.staged))
	}
}
