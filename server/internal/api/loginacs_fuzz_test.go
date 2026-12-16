package api

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzPostedForm feeds parsePostedForm arbitrary bodies: it never panics,
// and a body it takes gives a non-empty answer and the values a standard
// parse of the same body finds when that parse takes it, a state of ""
// where that parse finds none.
func FuzzPostedForm(f *testing.F) {
	for _, seed := range []string{
		"SAMLResponse=PHg%2B&RelayState=abc",
		"RelayState=abc&SAMLResponse=PHg+&other=1",
		"SAMLResponse=PHg%2B&SAMLResponse=PHk%2B&RelayState=abc",
		"SAMLResponse=&RelayState=abc",
		"SAMLResponse=PHg%ZZ&RelayState=abc",
		"SAML%52esponse=PHg%2B&RelayState=" + strings.Repeat("s", 81),
		"SAMLResponse=PHg%2B",
		"&&SAMLResponse=PHg%2B&&RelayState=&",
		"SAMLResponse=a=b&RelayState=c;d",
		"x%ZZ=1&SAMLResponse=PHg%2B&RelayState=abc",
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		answer, state, err := parsePostedForm(body, "SAMLResponse", "RelayState")
		if err != nil {
			return
		}
		if answer == "" {
			t.Fatalf("taken %q: answer %q, state %q", body, answer, state)
		}
		std, perr := url.ParseQuery(string(body))
		if perr != nil {
			return
		}
		if got := std["SAMLResponse"]; len(got) != 1 || got[0] != answer {
			t.Fatalf("taken %q: answer %q, the standard parse %q", body, answer, got)
		}
		if got := std["RelayState"]; len(got) > 1 || (len(got) == 1 && got[0] != state) || (len(got) == 0 && state != "") {
			t.Fatalf("taken %q: state %q, the standard parse %q", body, state, got)
		}
	})
}
