package saml

import (
	"bytes"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/samltest"
)

// refused fails the test unless an answer proved nothing and named nobody.
func refused(t testing.TB, what string, idn login.Identity, res login.Result) {
	t.Helper()
	if res != login.ResultBadProof || idn != (login.Identity{}) {
		t.Fatalf("%s: result %v identity %+v, want a bad proof naming nobody", what, res, idn)
	}
}

// Each published signature-wrapping shape is refused: by the pre-scan, and
// by the signature and binding checks behind it when the pre-scan is passed
// by.
func TestSignatureWrapping(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	for _, shape := range []string{"XSW1", "XSW2", "XSW3", "XSW4", "XSW5", "XSW6", "XSW7", "XSW8"} {
		t.Run(shape, func(t *testing.T) {
			mode := "assertion"
			if shape == "XSW1" || shape == "XSW2" {
				mode = "response"
			}
			f.Sign(mode)
			s := newStart()
			evil := f.Wrap(t, answer(t, p, f, s), shape)
			idn, res := finish(p, s, evil)
			refused(t, shape, idn, res)
			idn, res = p.check(s, decoded(t, evil))
			refused(t, shape+" past the pre-scan", idn, res)
		})
	}
}

// An answer whose signature does not hold, or that a good signature binds to
// another party, request or place, is refused under every signing shape.
func TestTampered(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	for _, mode := range []string{"assertion", "response", "both"} {
		for _, tamper := range []string{"signature", "otherkey", "issuer", "audience", "no-audience", "recipient", "destination", "inresponseto", "no-inresponseto"} {
			t.Run(mode+"/"+tamper, func(t *testing.T) {
				f.Sign(mode)
				f.Tamper(tamper)
				idn, res := signIn(t, p, f, newStart())
				refused(t, tamper, idn, res)
			})
		}
	}
}

// With two certificates listed, an answer is verified again under each one
// alone when the pair refuses it; every pass is the whole verification, so an
// answer refused for anything but which certificate signed it is refused by
// every pass, whether its signatures carry their certificate or not.
func TestTheRetryRefusesWhatTheStoreRefuses(t *testing.T) {
	f := samltest.New(t)
	f.RotateKeys(true)
	p := newProvider(t, f, nil)
	if len(p.certs) != 2 {
		t.Fatalf("%d certificates listed", len(p.certs))
	}
	for _, shape := range []string{"certificate", "none"} {
		f.KeyInfo(shape)
		for _, mode := range []string{"assertion", "response", "both"} {
			for _, tamper := range []string{"signature", "otherkey", "issuer", "audience", "no-audience", "recipient",
				"destination", "inresponseto", "no-inresponseto", "notbefore", "expired", "two-assertions", "transient", "empty-nameid"} {
				f.Sign(mode)
				f.Tamper(tamper)
				s := newStart()
				form := answer(t, p, f, s)
				idn, res := finish(p, s, form)
				refused(t, shape+"/"+mode+"/"+tamper, idn, res)
				idn, res = p.check(s, decoded(t, form))
				refused(t, shape+"/"+mode+"/"+tamper+" past the pre-scan", idn, res)
			}
		}
		f.Sign("none")
		idn, res := signIn(t, p, f, newStart())
		refused(t, shape+"/unsigned", idn, res)
		for _, shape2 := range []string{"XSW1", "XSW2", "XSW3", "XSW4", "XSW5", "XSW6", "XSW7", "XSW8"} {
			mode := "assertion"
			if shape2 == "XSW1" || shape2 == "XSW2" {
				mode = "response"
			}
			f.Sign(mode)
			s := newStart()
			evil := f.Wrap(t, answer(t, p, f, s), shape2)
			idn, res := p.check(s, decoded(t, evil))
			refused(t, shape+"/"+shape2+" past the pre-scan", idn, res)
		}
	}
}

// The response's Destination is required even where the library would let
// its absence pass.
func TestADestinationIsRequired(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	s := newStart()
	doc := decoded(t, answer(t, p, f, s))
	without := removeAttr(t, doc, "Destination")
	idn, res := finish(p, s, encoded(without))
	refused(t, "no Destination", idn, res)
}

// removeAttr answers doc without the first attribute called name.
func removeAttr(t testing.TB, doc []byte, name string) []byte {
	t.Helper()
	re := regexp.MustCompile(` ` + name + `="[^"]*"`)
	loc := re.FindIndex(doc)
	if loc == nil {
		t.Fatalf("no %s attribute", name)
	}
	return append(bytes.Clone(doc[:loc[0]]), doc[loc[1]:]...)
}

// Where only the assertion is signed, the Response's own InResponseTo is
// unsigned; when present it must still name this start's request.
func TestAResponseInResponseToMustMatch(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	s := newStart()
	doc := decoded(t, answer(t, p, f, s))
	rid := []byte(`InResponseTo="` + requestID(s.Nonce) + `"`)
	if bytes.Count(doc, rid) != 2 {
		t.Fatalf("the answer names the request %d times", bytes.Count(doc, rid))
	}
	other := bytes.Replace(doc, rid, []byte(`InResponseTo="_another-request"`), 1)
	idn, res := finish(p, s, encoded(other))
	refused(t, "another request on the Response", idn, res)
	if _, res := finish(p, s, encoded(removeAttr(t, doc, "InResponseTo"))); res != login.ResultOK {
		t.Fatalf("no InResponseTo on the Response: %v", res)
	}
}

// An answer the provider sends unasked (from its app tile) answers no
// request of HyperDrop's, so it signs nobody in, even carrying a live start's
// state.
func TestUnsolicited(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	s := newStart()
	answer(t, p, f, s)
	for _, mode := range []string{"assertion", "response", "both"} {
		f.Sign(mode)
		idn, res := finish(p, s, f.Unsolicited(t, s.State))
		refused(t, mode, idn, res)
	}
}

// An answer carries exactly one assertion, in the clear.
func TestOneAssertionOnly(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	for _, mode := range []string{"assertion", "response", "both"} {
		for _, tamper := range []string{"two-assertions", "encrypted"} {
			f.Sign(mode)
			f.Tamper(tamper)
			s := newStart()
			form := answer(t, p, f, s)
			idn, res := finish(p, s, form)
			refused(t, mode+"/"+tamper, idn, res)
			if tamper == "two-assertions" {
				idn, res = p.check(s, decoded(t, form))
				refused(t, mode+"/"+tamper+" past the pre-scan", idn, res)
			}
		}
	}
}

// A signature or digest over SHA-1 is refused.
func TestSHA1IsRefused(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	f.SHA1(true)
	for _, mode := range []string{"assertion", "response", "both"} {
		f.Sign(mode)
		idn, res := signIn(t, p, f, newStart())
		refused(t, mode, idn, res)
	}
}

// A DOCTYPE is refused before anything expands it, in little time and
// memory; a comment or a processing instruction that would cut the NameID
// short is refused too.
func TestXMLAttacks(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)

	s := newStart()
	f.Tamper("doctype")
	form := answer(t, p, f, s)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	idn, res := finish(p, s, form)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	refused(t, "doctype", idn, res)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("doctype: %v, %d bytes allocated", took, alloc)
	if took > 50*time.Millisecond || alloc >= 1<<20 {
		t.Fatalf("doctype: %v and %d bytes allocated, want under 50 ms and 1 MiB", took, alloc)
	}

	for _, tamper := range []string{"comment-in-nameid", "pi"} {
		f.Tamper(tamper)
		idn, res := signIn(t, p, f, newStart())
		refused(t, tamper, idn, res)
	}
}

// An answer is good for the request it answers only: handed to another
// start, it proves nothing.
func TestAnAnswerIsUsedOnce(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	s := newStart()
	form := answer(t, p, f, s)
	if _, res := finish(p, s, form); res != login.ResultOK {
		t.Fatalf("its own start: %v", res)
	}
	other := newStart()
	idn, res := finish(p, other, form)
	refused(t, "another start", idn, res)
	other.State = s.State
	idn, res = finish(p, other, form)
	refused(t, "another nonce under the same state", idn, res)
}

// The pre-scan refuses each shape it names and takes a good answer.
func TestPrescan(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	good := string(decoded(t, answer(t, p, f, newStart())))
	body := good[strings.Index(good, "<samlp:Response"):]
	const sha1Sig = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	const sha256Sig = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	const sha256Dig = "http://www.w3.org/2001/04/xmlenc#sha256"
	if err := prescan([]byte(good)); err != nil {
		t.Fatalf("a good answer: %v", err)
	}
	if err := prescan([]byte(body)); err != nil {
		t.Fatalf("a good answer without its declaration: %v", err)
	}
	if !strings.Contains(good, sha256Sig) || !strings.Contains(good, sha256Dig) {
		t.Fatal("the fake signs with other algorithms than the cases replace")
	}
	deep := strings.Repeat("<a>", 64) + strings.Repeat("</a>", 64)
	for _, c := range []struct{ name, doc string }{
		{"empty", ""},
		{"not XML", "hello"},
		{"a DOCTYPE", `<?xml version="1.0"?><!DOCTYPE x>` + body},
		{"an ENTITY", `<!ENTITY x "y">` + body},
		{"a comment", strings.Replace(good, "</saml:Issuer>", "<!-- x --></saml:Issuer>", 1)},
		{"a comment after the root", good + "<!-- x -->"},
		{"a processing instruction", strings.Replace(good, "</saml:Issuer>", "<?x y?></saml:Issuer>", 1)},
		{"a second declaration", `<?xml version="1.0"?>` + "\n" + good},
		{"a declaration after a space", " " + good},
		{"an EncryptedAssertion", strings.Replace(good, "</samlp:Response>", `<saml:EncryptedAssertion/></samlp:Response>`, 1)},
		{"an EncryptedAssertion in another namespace", strings.Replace(good, "</samlp:Response>", `<EncryptedAssertion xmlns="urn:x"/></samlp:Response>`, 1)},
		{"two assertions", strings.Replace(good, "</samlp:Response>", `<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>`, 1)},
		{"an assertion deep inside", strings.Replace(good, "</samlp:Status>", `<samlp:StatusDetail><x:Assertion xmlns:x="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:StatusDetail></samlp:Status>`, 1)},
		{"an RSA-SHA1 signature", strings.Replace(good, sha256Sig, sha1Sig, 1)},
		{"an ECDSA-SHA1 signature", strings.Replace(good, sha256Sig, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1", 1)},
		{"a SHA-1 digest", strings.Replace(good, sha256Dig, "http://www.w3.org/2000/09/xmldsig#sha1", 1)},
		{"a SHA-1 digest named twice", strings.Replace(good, `Algorithm="`+sha256Dig+`"`, `Algorithm="`+sha256Dig+`" x:Algorithm="http://www.w3.org/2000/09/xmldsig#SHA1" xmlns:x="urn:x"`, 1)},
		{"a second root", good + "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"/>"},
		{"text after the root", good + "x"},
		{"text before the root", "x" + body},
		{"another root", strings.Replace(strings.Replace(body, "samlp:Response", "samlp:LogoutResponse", 1), "</samlp:Response>", "</samlp:LogoutResponse>", 1)},
		{"deeper than 64 elements", strings.Replace(good, "</samlp:Response>", deep+"</samlp:Response>", 1)},
		{"too many tokens", strings.Replace(good, "</samlp:Response>", strings.Repeat("<x/>", maxXMLTokens/3)+"</samlp:Response>", 1)},
		{"an unclosed element", strings.TrimSuffix(strings.TrimSpace(good), "</samlp:Response>")},
		{"another encoding", strings.Replace(good, `encoding="UTF-8"`, `encoding="ISO-8859-1"`, 1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := prescan([]byte(c.doc)); err == nil {
				t.Fatal("taken")
			}
		})
	}
	shallow := strings.Repeat("<a>", 50) + strings.Repeat("</a>", 50)
	if err := prescan([]byte(strings.Replace(good, "</samlp:Response>", shallow+"</samlp:Response>", 1))); err != nil {
		t.Fatalf("50 elements deep: %v", err)
	}
	if err := prescan([]byte(good + "\n \t")); err != nil {
		t.Fatalf("spaces after the root: %v", err)
	}
}
