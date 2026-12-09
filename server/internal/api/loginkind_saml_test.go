package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/login/outbound"
	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/login/samltest"
	"hyperdrop/server/internal/metadb"
)

// samlFixture is a loginTestFixture whose company logins reach a fake SAML
// identity provider (idp) through its client, on a development server.
type samlFixture struct {
	loginTestFixture
	idp *samltest.Fake
}

func newSAMLFixture(t *testing.T) samlFixture {
	t.Helper()
	s := newLoginTestFixture(t)
	idp := samltest.New(t)
	s.f.hd.logins.outbound = idp.HTTP()
	return samlFixture{loginTestFixture: s, idp: idp}
}

// byAddress is the SAML details reaching the fake by its metadata address,
// labelled Acme SSO, with extra over them (a nil value leaves a field out).
func (s samlFixture) byAddress(extra map[string]any) map[string]any {
	return withFields(map[string]any{"label": "Acme SSO", "metadataUrl": s.idp.MetadataURL()}, extra)
}

// byDocument is the SAML details carrying the fake's metadata document,
// labelled Acme SSO, with extra over them.
func (s samlFixture) byDocument(extra map[string]any) map[string]any {
	return withFields(map[string]any{"label": "Acme SSO", "metadataXml": string(s.idp.Metadata())}, extra)
}

// withFields is base with extra set over it, a nil value removing a field.
func withFields(base, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// plainJSON is fields as a JSON object as a browser writes it, <, > and &
// unescaped, with the admin's step-up when stepUp.
func plainJSON(t *testing.T, fields map[string]any, stepUp bool) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(fields); err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSpace(b.String())
	if stepUp {
		body = strings.TrimSuffix(body, "}") + adminStepUp(t) + "}"
	}
	return body
}

// samlSaved is the credentials route's answer to a SAML save.
type samlSaved struct {
	Pending  bool `json:"pending"`
	Provider struct {
		HasPending     bool   `json:"hasPending"`
		HasCredentials bool   `json:"hasCredentials"`
		EntityID       string `json:"entityId"`
		ACSURL         string `json:"acsUrl"`
		SPMetadataURL  string `json:"spMetadataUrl"`
		StartURL       string `json:"startUrl"`
		Pending        *struct {
			Issuer string                     `json:"issuer"`
			Label  string                     `json:"label"`
			SAML   map[string]json.RawMessage `json:"saml"`
		} `json:"pending"`
	} `json:"provider"`
}

// idpCertificates are the fake's signing certificates, base64 DER, as its
// metadata lists them.
func (s samlFixture) idpCertificates(t *testing.T) []string {
	t.Helper()
	idp, err := saml.ParseMetadata(s.idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, der := range idp.Certificates {
		out = append(out, base64.StdEncoding.EncodeToString(der))
	}
	return out
}

// samlBack is the browser's way back from the fake to the callback of the
// login id, after the person signed in at the fake's page for authURL: the
// form the page posts to the ACS, and the callback the ACS sends the
// browser to, carrying the sign-in cookie.
func (s samlFixture) samlBack(t *testing.T, id, authURL, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	return toCallback(t, s.f, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode()), cookie)
}

func TestSAMLDetailsLandPending(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	wantRefusal(t, "details without the step-up", s.credentials(t, id, jsonBody(t, s.byAddress(nil), false)),
		http.StatusForbidden, "step-up-required")
	if p := s.stored(t, id); p.HasPending || p.HasCredentials {
		t.Fatalf("details were stored without the step-up: %+v", p)
	}

	rec := s.credentials(t, id, jsonBody(t, s.byAddress(nil), true))
	if rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
	var out samlSaved
	unmarshal(t, rec, &out)
	base := "https://" + webAppHost + "/login/" + id
	p := out.Provider
	if !out.Pending || !p.HasPending || p.HasCredentials || p.EntityID != base+"/metadata" || p.ACSURL != base+"/acs" ||
		p.SPMetadataURL != base+"/metadata" || p.StartURL != base+"/start" || p.Pending == nil ||
		p.Pending.Label != "Acme SSO" || p.Pending.Issuer != s.idp.EntityID() {
		t.Fatalf("details answer = %s", rec.Body)
	}
	var meta, sso string
	var certs []struct {
		SHA256   string `json:"sha256"`
		NotAfter string `json:"notAfter"`
	}
	if json.Unmarshal(p.Pending.SAML["metadataUrl"], &meta) != nil || meta != s.idp.MetadataURL() ||
		json.Unmarshal(p.Pending.SAML["ssoUrl"], &sso) != nil || sso != strings.TrimSuffix(s.idp.EntityID(), "/metadata")+"/sso" ||
		json.Unmarshal(p.Pending.SAML["certificates"], &certs) != nil || len(certs) != 1 || len(certs[0].SHA256) != 64 ||
		!strings.HasPrefix(certs[0].NotAfter, "2100-01-01T00:00:00Z") || p.Pending.SAML["fetchedAt"] == nil {
		t.Fatalf("pending saml = %s", rec.Body)
	}
	if got := s.admin(t, "GET", providerPath(id, ""), ""); !strings.Contains(got.Body.String(), `"saml":{`) {
		t.Fatalf("GET answers no SAML details: %s", got.Body)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if pc.Issuer != s.idp.EntityID() || pc.ClientID != "" || pc.ClientSecret != "" || pc.Label != "Acme SSO" ||
		len(pc.Tenants) != 1 || pc.Tenants[0].ID != s.idp.EntityID() || pc.Settings.SAML == nil ||
		pc.Settings.SAML.MetadataURL != s.idp.MetadataURL() || pc.Settings.SAML.FetchedAt == 0 ||
		len(pc.Settings.SAML.Certificates) != 1 || pc.Settings.SAML.Certificates[0] != s.idpCertificates(t)[0] ||
		pc.Settings.SCIMMatch != "" {
		t.Fatalf("pending = %+v %+v", pc, pc.Settings.SAML)
	}

	rec = s.credentials(t, id, plainJSON(t, s.byDocument(nil), true))
	if rec.Code != http.StatusOK {
		t.Fatalf("details by document = %d %s", rec.Code, rec.Body)
	}
	var byDoc samlSaved
	unmarshal(t, rec, &byDoc)
	if pend := byDoc.Provider.Pending; pend == nil || pend.SAML["metadataUrl"] != nil || pend.SAML["fetchedAt"] != nil ||
		pend.SAML["ssoUrl"] == nil {
		t.Fatalf("details by document answer = %s", rec.Body)
	}
	if pc, err = s.f.db.PendingCredentials(id); err != nil || pc.Settings.SAML.MetadataURL != "" || pc.Settings.SAML.FetchedAt != 0 {
		t.Fatalf("pending by document = %+v %v", pc.Settings.SAML, err)
	}
}

// denseMetadata is the fake's metadata grown to exactly n bytes by a
// comment of quotes and line breaks after its root's start tag, each of
// which JSON doubles.
func (s samlFixture) denseMetadata(t *testing.T, n int) string {
	t.Helper()
	md := string(s.idp.Metadata())
	at := strings.Index(md, "<md:IDPSSODescriptor")
	pad := n - len(md) - len("<!---->")
	if at < 0 || pad < 0 {
		t.Fatal("the fake's metadata has no IDPSSODescriptor, or is too long")
	}
	filler := strings.Repeat("\"\n", pad/2) + strings.Repeat("\"", pad%2)
	out := md[:at] + "<!--" + filler + "-->" + md[at:]
	if len(out) != n {
		t.Fatalf("dense metadata of %d bytes, want %d", len(out), n)
	}
	return out
}

func TestSAMLDetailShapes(t *testing.T) {
	s := newSAMLFixture(t)
	s.f.hd.dep.AllowPrivate = false
	id := s.createKind(t, "saml")
	long := strings.Repeat("a", saml.AttributeNameMax+1)
	for _, c := range []struct {
		fields map[string]any
		word   string
	}{
		{map[string]any{"label": nil}, "label"},
		{map[string]any{"label": strings.Repeat("a", 61)}, "label"},
		{map[string]any{"label": "Acme\nSSO"}, "label"},
		{map[string]any{"metadataXml": nil}, "metadata address"},
		{map[string]any{"metadataUrl": "https://idp.acme.example/metadata"}, "not both"},
		{map[string]any{"metadataXml": nil, "metadataUrl": "http://idp.acme.example/metadata"}, "https://"},
		{map[string]any{"metadataXml": nil, "metadataUrl": "https://u:p@idp.acme.example/metadata"}, "metadata address"},
		{map[string]any{"metadataXml": nil, "metadataUrl": "https://idp.acme.example/metadata#x"}, "metadata address"},
		{map[string]any{"metadataXml": nil, "metadataUrl": "idp.acme.example/metadata"}, "metadata address"},
		{map[string]any{"metadataXml": nil, "metadataUrl": "https://idp.acme.example/" + strings.Repeat("m", 2048)}, "2048"},
		{map[string]any{"emailAttribute": long}, "email attribute"},
		{map[string]any{"emailAttribute": "mail\nx"}, "email attribute"},
		{map[string]any{"nameAttribute": long}, "name attribute"},
		{map[string]any{"requiredValue": "staff"}, "attribute"},
		{map[string]any{"requiredClaim": "groups"}, "value"},
		{map[string]any{"requiredClaim": "groups", "requiredValue": "a\nb"}, "required attribute"},
		{map[string]any{"scimMatch": "email"}, "scimmatch"},
		{map[string]any{"clientId": "c"}, "clientid"},
		{map[string]any{"clientSecret": "s"}, "clientsecret"},
		{map[string]any{"rosterToken": "xoxb-1"}, "rostertoken"},
		{map[string]any{"tenants": []string{}}, "tenants"},
		{map[string]any{"issuer": "https://idp.acme.example"}, "issuer"},
		{map[string]any{"tenantId": "t"}, "tenantid"},
		{map[string]any{"domains": []string{"acme.com"}}, "domains"},
		{map[string]any{"confirmPending": true}, "confirmpending"},
	} {
		// No step-up: the shape is answered before it is asked for.
		rec := s.credentials(t, id, plainJSON(t, s.byDocument(c.fields), false))
		what := jsonBody(t, c.fields, false)
		wantRefusal(t, what, rec, http.StatusBadRequest, "invalid")
		var body struct {
			Error string `json:"error"`
		}
		unmarshal(t, rec, &body)
		if !strings.Contains(strings.ToLower(body.Error), c.word) {
			t.Errorf("%s: the refusal %q does not name the %s", what, body.Error, c.word)
		}
		if s.stored(t, id).HasPending {
			t.Fatalf("%s: a refused shape was stored", what)
		}
	}

	// A document of saml.MetadataMaxBody bytes, every pad byte doubled in
	// JSON, is taken.
	dense := plainJSON(t, s.byDocument(map[string]any{"metadataXml": s.denseMetadata(t, saml.MetadataMaxBody)}), true)
	if len(dense) < 2*saml.MetadataMaxBody-8<<10 {
		t.Fatalf("the dense body is %d bytes, want near %d", len(dense), loginKinds["saml"].bodyMax)
	}
	if rec := s.credentials(t, id, dense); rec.Code != http.StatusOK {
		t.Fatalf("a dense document of the most bytes = %d %.300s", rec.Code, rec.Body)
	}
	// One byte more is refused by the shape, naming the field.
	rec := s.credentials(t, id, plainJSON(t, s.byDocument(map[string]any{"metadataXml": s.denseMetadata(t, saml.MetadataMaxBody+1)}), true))
	wantRefusal(t, "a document one byte over", rec, http.StatusBadRequest, "invalid")
	if !strings.Contains(rec.Body.String(), "metadataXml") {
		t.Fatalf("the refusal of a document one byte over does not name metadataXml: %s", rec.Body)
	}
	// A body over the kind's bound is refused by the decoder.
	over := strings.Repeat(`"`, int(loginKinds["saml"].bodyMax/2)+1)
	rec = s.credentials(t, id, plainJSON(t, s.byDocument(map[string]any{"metadataXml": over}), true))
	if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "" || !strings.Contains(rec.Body.String(), "invalid JSON") {
		t.Fatalf("a body over the bound = %d %.300s, want the decoder's 400", rec.Code, rec.Body)
	}

	// The SCIM match rides the pending slot.
	if rec := s.credentials(t, id, plainJSON(t, s.byDocument(map[string]any{"scimMatch": "userName"}), true)); rec.Code != http.StatusOK {
		t.Fatalf("scimMatch userName = %d %s", rec.Code, rec.Body)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SCIMMatch != metadb.SCIMMatchUserName {
		t.Fatalf("pending match = %q %v", pc.Settings.SCIMMatch, err)
	}
	if rec := s.credentials(t, id, plainJSON(t, s.byDocument(map[string]any{"scimMatch": "externalId"}), true)); rec.Code != http.StatusOK {
		t.Fatalf("scimMatch externalId = %d %s", rec.Code, rec.Body)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SCIMMatch != "" {
		t.Fatalf("pending match = %q %v, want the externalId match stored as none", pc.Settings.SCIMMatch, err)
	}
}

// The SAML fields are refused by every other kind.
func TestTheOtherKindsRefuseTheSAMLFields(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "oidc")
	for _, field := range []string{"metadataUrl", "metadataXml", "emailAttribute", "nameAttribute", "scimMatch"} {
		fields := withFields(pasteFields("oidc", s.op), map[string]any{field: "x"})
		wantRefusal(t, "oidc with "+field, s.credentials(t, id, jsonBody(t, fields, false)), http.StatusBadRequest, "invalid")
	}
	s.drop(t, id)
	id = s.createKind(t, "slack")
	for _, field := range []string{"metadataUrl", "metadataXml", "emailAttribute", "nameAttribute", "scimMatch"} {
		body := `{"clientId":"c","clientSecret":"s","rosterToken":"xoxb-1","` + field + `":"x"}`
		wantRefusal(t, "slack with "+field, s.credentials(t, id, body), http.StatusBadRequest, "invalid")
	}
}

func TestSAMLSaveAndTest(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	body := withFields(s.byAddress(nil), map[string]any{"test": true, "currentPassword": testAdminPassword})
	authURL, cookie := startedTest(t, s.f.req(t, "POST", providerPath(id, "/credentials"), s.session, jsonBody(t, body, false)))
	if !strings.HasPrefix(authURL, strings.TrimSuffix(s.idp.EntityID(), "/metadata")+"/sso?") {
		t.Fatalf("the test starts at %s, want the fake's sign-in address", authURL)
	}
	landsOn(t, s.samlBack(t, id, authURL, cookie), "/app/admin/teams/logins?tested="+id)
	p := s.stored(t, id)
	if !p.HasCredentials || p.HasPending || p.VerifiedAt == nil || p.Issuer != s.idp.EntityID() || p.ClientID != "" ||
		p.Settings.SAML == nil || p.Label != "Acme SSO" {
		t.Fatalf("after the test = %+v", p)
	}
	if secrets, err := s.f.db.ProviderSecrets(id); err != nil || secrets.ClientSecret != "" {
		t.Fatalf("the adopted secret = %q %v, want none", secrets.ClientSecret, err)
	}
}

func TestSAMLMatchIsFixedWhileATokenExists(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("mint = %d %s", rec.Code, rec.Body)
	}
	rec := s.credentials(t, id, jsonBody(t, s.byDocument(map[string]any{"scimMatch": "userName"}), true))
	wantRefusal(t, "another match while a token exists", rec, http.StatusConflict, "conflict")
	if !strings.Contains(rec.Body.String(), "Revoke the SCIM token before changing how people are matched.") {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if s.stored(t, id).HasPending {
		t.Fatal("a refused match was stored")
	}
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(map[string]any{"scimMatch": "externalId"}), true)); rec.Code != http.StatusOK {
		t.Fatalf("the same match = %d %s", rec.Code, rec.Body)
	}
	if rec := s.admin(t, "DELETE", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(map[string]any{"scimMatch": "userName"}), true)); rec.Code != http.StatusOK {
		t.Fatalf("another match once revoked = %d %s", rec.Code, rec.Body)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SCIMMatch != metadb.SCIMMatchUserName {
		t.Fatalf("pending match = %q %v", pc.Settings.SCIMMatch, err)
	}
}

// auditOnFor gives the fixture's server an audit log that is on, and answers
// it as an auditFixture to read its entries.
func (s samlFixture) auditOnFor(t *testing.T) auditFixture {
	t.Helper()
	s.f.hd.auditLog.Close()
	l := auditlog.New(auditlog.Options{Dir: s.f.dir})
	s.f.hd.auditLog = l
	auditOn(t, s.f.hd)
	return auditFixture{h: s.f.h, hd: s.f.hd, db: s.f.db, dir: s.f.dir, log: l}
}

// waitForCount answers the entries once n have action, failing after 10 s.
func (f auditFixture) waitForCount(t *testing.T, action string, n int) []auditlog.Entry {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := f.waitFor(t, action)
		have := 0
		for _, e := range got {
			if e.Action == action {
				have++
			}
		}
		if have >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d %s entries within 10 s, want %d; the file holds %+v", have, action, n, got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSAMLSaveWritesItsEntry(t *testing.T) {
	s := newSAMLFixture(t)
	a := s.auditOnFor(t)
	id := s.createKind(t, "saml")
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(nil), true)); rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
	raw := s.mintSetupLink(t, id)
	if rec := pasteBody(t, s.f, raw, jsonBody(t, s.byDocument(nil), false)); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	got := a.waitForCount(t, auditlog.ActLoginCredentials, 2)
	var created, saved, pasted int
	for _, e := range got {
		switch {
		case e.Action == auditlog.ActLoginCreated:
			created++
			if e.Target != "SAML" {
				t.Errorf("the creation names the login %q, want SAML", e.Target)
			}
		case e.Action == auditlog.ActLoginCredentials && e.Via == auditlog.ViaSetupLink:
			pasted++
			if e.Target != "SAML" {
				t.Errorf("the paste's entry = %+v", e)
			}
		case e.Action == auditlog.ActLoginCredentials:
			saved++
			if e.Actor != metadb.DefaultAdminName || e.ActorKind != auditlog.KindUser || e.Target != "SAML" {
				t.Errorf("the save's entry = %+v", e)
			}
		}
	}
	if created != 1 || saved != 1 || pasted != 1 {
		t.Fatalf("%d creations, %d saves and %d pastes in %+v; want one each", created, saved, pasted, got)
	}
}

// refusedAddress is the one refusal of every sign-in address the parser or
// the login client refuses: true of each, quoting none of them.
const refusedAddress = "This provider's metadata gives a sign-in address HyperDrop cannot use. It must be a full https address."

func TestSAMLMetadataRefusals(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	md := string(s.idp.Metadata())
	sso := strings.TrimSuffix(s.idp.EntityID(), "/metadata") + "/sso"
	ours := string(saml.SPMetadata("https://"+webAppHost+"/login/"+id+"/metadata", "https://"+webAppHost+"/login/"+id+"/acs"))
	for _, c := range []struct {
		name, xml, want string
		production      bool
	}{
		{"HyperDrop's own metadata", ours, "This is HyperDrop's own metadata. Paste the metadata of your identity provider's app.", false},
		{"signed requests", strings.Replace(md, `WantAuthnRequestsSigned="false"`, `WantAuthnRequestsSigned="true"`, 1),
			"This provider asks for signed sign-in requests. Turn that off in its app: HyperDrop's requests are not signed.", false},
		{"no metadata", "<foo/>", "HyperDrop cannot sign in with this metadata: the root element is foo, not an EntityDescriptor.", false},
		{"an http sign-in address", strings.Replace(md, `Location="`+sso, `Location="http://`+strings.TrimPrefix(sso, "https://"), 1),
			refusedAddress, true},
	} {
		if c.production {
			s.f.hd.logins.outbound = outbound.New(outbound.Policy{})
		}
		rec := s.credentials(t, id, plainJSON(t, map[string]any{"label": "Acme SSO", "metadataXml": c.xml}, true))
		s.f.hd.logins.outbound = s.idp.HTTP()
		wantRefusal(t, c.name, rec, http.StatusBadRequest, "invalid")
		if !strings.Contains(rec.Body.String(), c.want) {
			t.Fatalf("%s: the refusal %s does not say %q", c.name, rec.Body, c.want)
		}
		if s.stored(t, id).HasPending {
			t.Fatalf("%s: a refused document was stored", c.name)
		}
	}
	s.idp.Down(true)
	wantRefusal(t, "a provider that is down", s.credentials(t, id, jsonBody(t, s.byAddress(nil), true)),
		http.StatusServiceUnavailable, "provider-unavailable")
	if s.stored(t, id).HasPending {
		t.Fatal("details of a provider that is down were stored")
	}
}

// Every sign-in address the parser refuses, whatever is wrong with it, is
// refused with refusedAddress, which names none of them.
func TestARefusedSignInAddressIsOneSentence(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	md := string(s.idp.Metadata())
	sso := strings.TrimSuffix(s.idp.EntityID(), "/metadata") + "/sso"
	for _, c := range []struct{ name, location string }{
		{"another scheme", "javascript:alert(1)"},
		{"a relative address", "/sso"},
		{"an https address with no host", "https://"},
		{"an https address with a control character", "https://idp.acme.example/s&#9;so"},
	} {
		doc := strings.Replace(md, `Location="`+sso+`"`, `Location="`+c.location+`"`, 1)
		rec := s.credentials(t, id, plainJSON(t, map[string]any{"label": "Acme SSO", "metadataXml": doc}, true))
		wantRefusal(t, c.name, rec, http.StatusBadRequest, "invalid")
		var body struct {
			Error string `json:"error"`
		}
		unmarshal(t, rec, &body)
		if body.Error != refusedAddress {
			t.Fatalf("%s: the refusal %q, want %q", c.name, body.Error, refusedAddress)
		}
		if s.stored(t, id).HasPending {
			t.Fatalf("%s: a refused document was stored", c.name)
		}
	}
}

func TestTheOtherKindsKeepTheirBound(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "oidc")
	fields := withFields(pasteFields("oidc", s.op), map[string]any{"clientSecret": strings.Repeat("s", 65<<10)})
	rec := s.credentials(t, id, jsonBody(t, fields, true))
	if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "" {
		t.Fatalf("an oidc body of 65 KiB = %d %.200s, want the decoder's 400", rec.Code, rec.Body)
	}
	raw := s.mintSetupLink(t, id)
	fields["clientSecret"] = strings.Repeat("s", 17<<10)
	rec = pasteBody(t, s.f, raw, jsonBody(t, fields, false))
	if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "" {
		t.Fatalf("an oidc paste of 17 KiB = %d %.200s, want the decoder's 400", rec.Code, rec.Body)
	}
	wantRefusal(t, "credentials of an unknown login", s.credentials(t, "nope", "not json"), http.StatusNotFound, "not-found")
}

func TestASAMLPasteLink(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	rec := s.admin(t, "POST", providerPath(id, "/setup-link"), withStepUpIn(t, "{}"))
	var link struct {
		URL     string `json:"url"`
		Request string `json:"request"`
	}
	unmarshal(t, rec, &link)
	base := "https://" + webAppHost + "/login/" + id
	for _, want := range []string{"SAML 2.0 app", "Entity ID (Audience) " + base + "/metadata", "ACS (Single sign-on) URL " + base + "/acs",
		"the sign-on URL " + base + "/start", "a value that never changes for a person", "here: " + link.URL} {
		if !strings.Contains(link.Request, want) {
			t.Fatalf("the request %q does not say %q", link.Request, want)
		}
	}
	raw := strings.TrimPrefix(link.URL, "https://"+webAppHost+"/app/login-setup/")

	info := s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", "")
	var got map[string]string
	unmarshal(t, info, &got)
	for k, v := range map[string]string{"kind": "saml", "entityId": base + "/metadata", "acsUrl": base + "/acs",
		"spMetadataUrl": base + "/metadata", "startUrl": base + "/start", "redirectUrl": base + "/callback"} {
		if got[k] != v {
			t.Fatalf("the paste page's read %v: %s = %q, want %q", got, k, got[k], v)
		}
	}

	addr := "198.51.100.71:5000"
	bad := withFields(s.byDocument(nil), map[string]any{"clientSecret": "s"})
	wantRefusal(t, "a paste with a client secret", pasteBody(t, s.f, raw, plainJSON(t, bad, false), from(addr)),
		http.StatusBadRequest, "invalid")
	if left := setupGuessesLeft(s.f, addr); left != pwFailLimit-1 {
		t.Fatalf("%d guesses left, want %d: the refusal counts as a wrong guess", left, pwFailLimit-1)
	}
	rec = pasteBody(t, s.f, raw, plainJSON(t, s.byDocument(nil), false), from(addr))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pending":true`) {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	if p := s.stored(t, id); !p.HasPending || p.HasCredentials {
		t.Fatalf("after the paste = %+v, want pending only", p)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || !pc.Pasted || pc.Issuer != s.idp.EntityID() {
		t.Fatalf("pending = %+v %v", pc, err)
	}
	wantRefusal(t, "the spent link", s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", ""), http.StatusGone, "login-expired")
}

// samlChoice is the part of a login's record the provider choice moves.
type samlChoice struct {
	SAMLProvider string `json:"samlProvider"`
	SCIMMatch    string `json:"scimMatch"`
}

// chooseProvider sends the SAML provider choice body (a JSON value) for the
// login id, without the step-up.
func (s samlFixture) chooseProvider(t *testing.T, id, body string) *httptest.ResponseRecorder {
	t.Helper()
	return s.admin(t, "PATCH", providerPath(id, ""), `{"samlProvider":`+body+`}`)
}

// chooseStepped is chooseProvider from the elevated web session, with its
// step-up (the password alone).
func (s samlFixture) chooseStepped(t *testing.T, id, body string) *httptest.ResponseRecorder {
	t.Helper()
	return s.f.req(t, "PATCH", providerPath(id, ""), s.session,
		`{"samlProvider":`+body+`,"currentPassword":"`+testAdminPassword+`"}`)
}

func TestTheSAMLProviderChoiceSetsTheMatch(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	var got samlChoice
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &got)
	if got.SAMLProvider != "" {
		t.Fatalf("a new login answers the choice %q, want none", got.SAMLProvider)
	}
	for _, c := range []struct{ choice, match, stored string }{
		{"okta", "userName", metadb.SCIMMatchUserName}, {"entra", "externalId", ""}, {"google", "externalId", ""},
		{"other", "externalId", ""}, {"okta", "userName", metadb.SCIMMatchUserName},
	} {
		rec := s.chooseProvider(t, id, `"`+c.choice+`"`)
		if rec.Code != http.StatusOK {
			t.Fatalf("choosing %s = %d %s", c.choice, rec.Code, rec.Body)
		}
		unmarshal(t, rec, &got)
		if got != (samlChoice{c.choice, c.match}) {
			t.Fatalf("after choosing %s the login answers %+v", c.choice, got)
		}
		if p := s.stored(t, id); p.Settings.SAMLProvider != c.choice || p.Settings.SCIMMatch != c.stored || p.Settings.SAML != nil {
			t.Fatalf("after choosing %s the settings are %+v", c.choice, p.Settings)
		}
	}
	for _, bad := range []string{`"azure"`, `""`, `"Okta"`, `null`} {
		wantRefusal(t, "the choice "+bad, s.chooseProvider(t, id, bad), http.StatusBadRequest, "invalid")
	}
	if rec := s.chooseProvider(t, id, `5`); rec.Code != http.StatusBadRequest {
		t.Fatalf("the choice 5 = %d %s, want 400", rec.Code, rec.Body)
	}
	if p := s.stored(t, id); p.Settings.SAMLProvider != "okta" {
		t.Fatalf("a refused choice moved the stored one: %+v", p.Settings)
	}

	s.drop(t, id)
	id = s.createKind(t, "okta")
	wantRefusal(t, "a choice on an Okta login", s.chooseProvider(t, id, `"okta"`), http.StatusBadRequest, "invalid")
	if p := s.stored(t, id); p.Settings != (metadb.ProviderSettings{}) {
		t.Fatalf("a refused choice was stored: %+v", p.Settings)
	}
}

func TestTheSAMLProviderChoiceSurvivesAPasteAndTheTest(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	if rec := s.chooseProvider(t, id, `"okta"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing okta = %d %s", rec.Code, rec.Body)
	}
	raw := s.mintSetupLink(t, id)
	if rec := pasteBody(t, s.f, raw, plainJSON(t, s.byDocument(map[string]any{"samlProvider": "entra"}), false)); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "samlProvider") {
		t.Fatalf("a paste naming a provider = %d %s, want the field refused", rec.Code, rec.Body)
	}
	if rec := pasteBody(t, s.f, raw, plainJSON(t, s.byDocument(nil), false)); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil || !pc.Pasted || pc.Settings.SCIMMatch != metadb.SCIMMatchUserName || pc.Settings.SAMLProvider != "okta" {
		t.Fatalf("the pasted details = %+v %v, want Okta's choice and match", pc.Settings, err)
	}
	var got samlChoice
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &got)
	if got != (samlChoice{"okta", "userName"}) {
		t.Fatalf("with details waiting the login answers %+v", got)
	}

	// Another choice while the details wait moves them too.
	rec := s.chooseStepped(t, id, `"entra"`)
	if rec.Code != http.StatusOK {
		t.Fatalf("choosing entra with details waiting = %d %s", rec.Code, rec.Body)
	}
	var waiting samlSaved
	unmarshal(t, rec, &waiting.Provider)
	if string(waiting.Provider.Pending.SAML["scimMatch"]) != `"externalId"` {
		t.Fatalf("the waiting details answer the match %s, want externalId", waiting.Provider.Pending.SAML["scimMatch"])
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || !pc.Pasted || pc.Settings.SCIMMatch != "" || pc.Settings.SAMLProvider != "entra" {
		t.Fatalf("the waiting details after choosing entra = %+v %v", pc.Settings, err)
	}
	if rec := s.chooseStepped(t, id, `"okta"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing okta again = %d %s", rec.Code, rec.Body)
	}

	body := withFields(s.byAddress(nil), map[string]any{"test": true, "currentPassword": testAdminPassword})
	authURL, cookie := startedTest(t, s.f.req(t, "POST", providerPath(id, "/credentials"), s.session, jsonBody(t, body, false)))
	landsOn(t, s.samlBack(t, id, authURL, cookie), "/app/admin/teams/logins?tested="+id)
	p := s.stored(t, id)
	if !p.HasCredentials || p.Settings.SAMLProvider != "okta" || p.Settings.SCIMMatch != metadb.SCIMMatchUserName {
		t.Fatalf("after the test the login is %+v, want Okta's choice and match", p.Settings)
	}

	// Another choice with the details in use moves them, the rest kept.
	if rec := s.chooseStepped(t, id, `"other"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing other with details in use = %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &got)
	if after := s.stored(t, id); got != (samlChoice{"other", "externalId"}) || after.Settings.SCIMMatch != "" ||
		after.Settings.SAML == nil || after.Issuer != p.Issuer || !after.HasCredentials {
		t.Fatalf("after choosing other the login answers %+v and stores %+v", got, after)
	}
}

func TestTheSAMLProviderChoiceKeepsTheMatchUnderAToken(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("mint = %d %s", rec.Code, rec.Body)
	}
	rec := s.chooseProvider(t, id, `"okta"`)
	wantRefusal(t, "Okta while a token ties people by externalId", rec, http.StatusConflict, "conflict")
	if !strings.Contains(rec.Body.String(), "Revoke the SCIM token before changing how people are matched.") {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if p := s.stored(t, id); p.Settings != (metadb.ProviderSettings{}) {
		t.Fatalf("a refused choice was stored: %+v", p.Settings)
	}
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(nil), true)); rec.Code != http.StatusOK {
		t.Fatalf("details under the token = %d %s", rec.Code, rec.Body)
	}
	for _, same := range []string{"entra", "google", "other"} {
		if rec := s.chooseStepped(t, id, `"`+same+`"`); rec.Code != http.StatusOK {
			t.Fatalf("choosing %s, the same match, with details waiting = %d %s", same, rec.Code, rec.Body)
		}
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SAMLProvider != "other" || pc.Settings.SCIMMatch != "" {
		t.Fatalf("the waiting details = %+v %v", pc.Settings, err)
	}
	wantRefusal(t, "Okta with details waiting under the token", s.chooseProvider(t, id, `"okta"`), http.StatusConflict, "conflict")
	if rec := s.admin(t, "DELETE", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := s.chooseStepped(t, id, `"okta"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing okta once revoked = %d %s", rec.Code, rec.Body)
	}
	if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("mint again = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "a save naming externalId under Okta's token",
		s.credentials(t, id, jsonBody(t, s.byDocument(map[string]any{"scimMatch": "externalId"}), true)), http.StatusConflict, "conflict")
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(nil), true)); rec.Code != http.StatusOK {
		t.Fatalf("a save naming no match = %d %s", rec.Code, rec.Body)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SCIMMatch != metadb.SCIMMatchUserName ||
		pc.Settings.SAMLProvider != "okta" {
		t.Fatalf("the saved details = %+v %v, want Okta's choice and match", pc.Settings, err)
	}
	wantRefusal(t, "Entra under Okta's token", s.chooseProvider(t, id, `"entra"`), http.StatusConflict, "conflict")
}

func TestTheSAMLProviderChoiceWritesItsEntries(t *testing.T) {
	s := newSAMLFixture(t)
	a := s.auditOnFor(t)
	id := s.createKind(t, "saml")
	if rec := s.chooseProvider(t, id, `"okta"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing okta = %d %s", rec.Code, rec.Body)
	}
	if rec := s.chooseProvider(t, id, `"other"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing other = %d %s", rec.Code, rec.Body)
	}
	if rec := s.chooseProvider(t, id, `"entra"`); rec.Code != http.StatusOK {
		t.Fatalf("choosing entra = %d %s", rec.Code, rec.Body)
	}
	var got []auditlog.FieldChanged
	for _, e := range a.waitForCount(t, auditlog.ActLoginSetting, 5) {
		if d, ok := e.Detail.(auditlog.FieldChanged); ok && e.Action == auditlog.ActLoginSetting {
			got = append(got, d)
		}
	}
	want := []auditlog.FieldChanged{
		{Field: "samlProvider", New: "okta"}, {Field: "scimMatch", Old: "externalId", New: "userName"},
		{Field: "samlProvider", Old: "okta", New: "other"}, {Field: "scimMatch", Old: "userName", New: "externalId"},
		{Field: "samlProvider", Old: "other", New: "entra"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the entries = %+v, want %+v", got, want)
	}
}

func TestTheSAMLProviderChoiceTakesTheStepUpOnceDetailsExist(t *testing.T) {
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	if rec := s.chooseProvider(t, id, `"okta"`); rec.Code != http.StatusOK {
		t.Fatalf("the first choice, no details = %d %s", rec.Code, rec.Body)
	}
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(nil), true)); rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "a bad value, details waiting, no step-up", s.chooseProvider(t, id, `"azure"`),
		http.StatusBadRequest, "invalid")
	wantRefusal(t, "a choice, details waiting, no step-up", s.chooseProvider(t, id, `"entra"`),
		http.StatusForbidden, "step-up-required")
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SAMLProvider != "okta" ||
		s.stored(t, id).Settings.SAMLProvider != "okta" {
		t.Fatalf("a choice without the step-up was stored: %+v %v", pc.Settings, err)
	}
	if rec := s.chooseStepped(t, id, `"entra"`); rec.Code != http.StatusOK {
		t.Fatalf("a choice with the step-up = %d %s", rec.Code, rec.Body)
	}
	if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("mint = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "a changed match under a token, no step-up", s.chooseProvider(t, id, `"okta"`),
		http.StatusConflict, "conflict")
}
