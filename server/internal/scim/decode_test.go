package scim

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func boolPtr(b bool) *bool { return &b }

func sameUser(t *testing.T, got, want User) {
	t.Helper()
	if got.ID != want.ID || got.ExternalID != want.ExternalID || got.UserName != want.UserName ||
		got.DisplayName != want.DisplayName || got.GivenName != want.GivenName ||
		got.FamilyName != want.FamilyName || got.Formatted != want.Formatted || got.Email != want.Email ||
		(got.Active == nil) != (want.Active == nil) || (got.Active != nil && *got.Active != *want.Active) {
		t.Fatalf("got  %+v (active %v)\nwant %+v (active %v)", got, deref(got.Active), want, deref(want.Active))
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

func TestDecodeUser(t *testing.T) {
	t.Parallel()

	t.Run("Okta's sample create", func(t *testing.T) {
		u, err := DecodeUser(readTestdata(t, "okta-create-user.json"))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{
			ExternalID: "00ujl29u0le5T6Aj10h7", UserName: "test.user@okta.local", DisplayName: "Test User",
			GivenName: "Test", FamilyName: "User", Email: "test.user@okta.local", Active: boolPtr(true),
		})
	})

	t.Run("Entra's sample create", func(t *testing.T) {
		u, err := DecodeUser(readTestdata(t, "entra-create-user.json"))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{
			ExternalID: "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef", UserName: "Test_User_00aa00aa-bb11-cc22-dd33-44ee44ee44ee",
			GivenName: "givenName", FamilyName: "familyName", Formatted: "givenName familyName",
			Email: "Test_User_11bb11bb-cc22-dd33-ee44-55ff55ff55ff@testuser.com", Active: boolPtr(true),
		})
	})

	t.Run("attribute names match in any case", func(t *testing.T) {
		u, err := DecodeUser([]byte(`{"USERNAME":"a","Name":{"GIVENNAME":"g"},"EMAILS":[{"VALUE":"e@x"}],"ACTIVE":"False"}`))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{UserName: "a", GivenName: "g", Email: "e@x", Active: boolPtr(false)})
	})

	t.Run("unknown attributes, extensions and password are ignored", func(t *testing.T) {
		u, err := DecodeUser([]byte(`{
			"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:example:unknown"],
			"userName":"a","favouriteColour":"blue","password":"hunter2",
			"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"7","manager":{"value":"m"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{UserName: "a"})
	})

	t.Run("id and meta in a body are ignored", func(t *testing.T) {
		u, err := DecodeUser([]byte(`{"id":"` + newUUIDv4() + `","meta":{"resourceType":"Group"},"userName":"a"}`))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{UserName: "a"})
	})

	t.Run("active absent or null is not sent", func(t *testing.T) {
		for _, body := range []string{`{"userName":"a"}`, `{"userName":"a","active":null}`} {
			u, err := DecodeUser([]byte(body))
			if err != nil || u.Active != nil {
				t.Fatalf("%s: %+v %v", body, u, err)
			}
		}
	})

	t.Run("userName is required", func(t *testing.T) {
		for _, body := range []string{`{}`, `{"userName":""}`, `{"userName":"   "}`, `{"displayName":"a"}`} {
			_, err := DecodeUser([]byte(body))
			wantError(t, err, 400, "invalidValue")
		}
	})

	t.Run("a checked string over its bound or holding a control or format character", func(t *testing.T) {
		long := strings.Repeat("x", MaxString+1)
		for _, body := range []string{
			`{"userName":"a","displayName":"` + long + `"}`,
			`{"userName":"` + long + `"}`,
			`{"userName":"a\n"}`,
			`{"userName":"a","displayName":"a\u0000b"}`,
			`{"userName":"a","displayName":"a\u0085"}`,
			`{"userName":"a\u202eb"}`,
			`{"userName":"a","displayName":"evil\u202etxt.exe"}`,
			`{"userName":"a","displayName":"a\u200bb"}`,
		} {
			_, err := DecodeUser([]byte(body))
			wantError(t, err, 400, "invalidValue")
		}
		for _, body := range []string{
			`{"userName":"a","externalId":"` + long + `"}`,
			`{"userName":"a","externalId":"e\ufeff"}`,
			`{"userName":"a","externalId":"a\tb"}`,
			`{"userName":"a","externalId":[]}`,
			`{"userName":"a","externalId":5}`,
		} {
			u, err := DecodeUser([]byte(body))
			if err != nil || u.ExternalID != "" || u.Sent.Has(AttrExternalID) || u.UserName != "a" || u.BadExternalID == nil {
				t.Fatalf("%s: %+v, %v; want the externalId held back", body, u, err)
			}
			wantError(t, u.BadExternalID, 400, "invalidValue")
		}
		u, err := DecodeUser([]byte(`{"userName":"` + strings.Repeat("x", MaxString) + `","emails":[{"value":"` + strings.Repeat("x", MaxEmail) + `"}]}`))
		if err != nil || len(u.UserName) != MaxString || len(u.Email) != MaxEmail {
			t.Fatalf("strings at their bounds: %v", err)
		}
	})

	t.Run("a bad name part or email is dropped, not refused", func(t *testing.T) {
		long := strings.Repeat("x", MaxString+1)
		longEmail := strings.Repeat("x", MaxEmail+1)
		for _, body := range []string{
			`{"userName":"a","active":false,"name":{"familyName":"` + long + `","givenName":"G"}}`,
			`{"userName":"a","active":false,"name":{"familyName":"\t","givenName":"G"}}`,
			`{"userName":"a","active":false,"name":{"familyName":"L\u202e","givenName":"G"}}`,
			`{"userName":"a","active":false,"name":{"familyName":5,"givenName":"G"}}`,
			`{"userName":"a","active":false,"name":{"givenName":"G","formatted":{"x":1}},"emails":[{"value":"` + longEmail + `"}]}`,
			`{"userName":"a","active":false,"name":{"givenName":"G"},"emails":[{"value":"e\u0007@x","primary":true}]}`,
			`{"userName":"a","active":false,"name":{"givenName":"G"},"emails":[{"value":5}]}`,
			`{"userName":"a","active":false,"name":{"givenName":"G"},"emails":"x"}`,
			`{"userName":"a","active":false,"name":{"givenName":"G"},"emails":[7]}`,
		} {
			u, err := DecodeUser([]byte(body))
			if err != nil {
				t.Fatalf("%.80s: %v", body, err)
			}
			sameUser(t, u, User{UserName: "a", GivenName: "G", Active: boolPtr(false)})
		}
		u, err := DecodeUser([]byte(`{"userName":"a","name":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{UserName: "a"})
		u, err = DecodeUser([]byte(`{"userName":"a","emails":[{"value":"bad\u202e@x","primary":true},{"value":"b@x"}]}`))
		if err != nil || u.Email != "b@x" {
			t.Fatalf("an unusable primary falls back to a usable address: %+v %v", u, err)
		}
	})

	t.Run("the email kept", func(t *testing.T) {
		cases := []struct{ emails, want string }{
			{`[{"value":"a@x","primary":true},{"value":"b@x","primary":true}]`, "b@x"},
			{`[{"value":"a@x"},{"value":"b@x","primary":true}]`, "b@x"},
			{`[{"value":"a@x"},{"value":"b@x"}]`, "a@x"},
			{`[{"value":"a@x","primary":false},{"value":"b@x","primary":"True"}]`, "b@x"},
			{`[{"value":"","primary":true},{"value":"b@x"}]`, "b@x"},
			{`[]`, ""},
			{`null`, ""},
		}
		for _, c := range cases {
			u, err := DecodeUser([]byte(`{"userName":"a","emails":` + c.emails + `}`))
			if err != nil || u.Email != c.want {
				t.Errorf("%s: got %q %v, want %q", c.emails, u.Email, err, c.want)
			}
		}
	})

	t.Run("a body that is not a JSON object", func(t *testing.T) {
		for _, body := range []string{``, `[]`, `"a"`, `{"userName":"a"`, `{"userName":"a"} {}`, `null`} {
			_, err := DecodeUser([]byte(body))
			wantError(t, err, 400, "invalidSyntax")
		}
	})

	t.Run("a known attribute of the wrong type", func(t *testing.T) {
		for _, body := range []string{`{"userName":5}`, `{"userName":"a","displayName":5}`, `{"userName":"a","active":"yes"}`} {
			_, err := DecodeUser([]byte(body))
			wantError(t, err, 400, "invalidValue")
		}
	})
}

func TestActiveValueShapes(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]bool{
		`true`: true, `false`: false, `"True"`: true, `"False"`: false, `"TRUE"`: true, `"false"`: false, ` true `: true,
	} {
		got, err := ParseActive(json.RawMessage(raw))
		if err != nil || got != want {
			t.Errorf("ParseActive(%s) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{`1`, `0`, `"yes"`, `null`, `[]`, `{}`, ``, `"true `, `"true"x`} {
		_, err := ParseActive(json.RawMessage(raw))
		wantError(t, err, 400, "invalidValue")
	}
}

func TestDecodeGroup(t *testing.T) {
	t.Parallel()
	u1, u2 := newUUIDv4(), newUUIDv4()

	g, err := DecodeGroup([]byte(fmt.Sprintf(`{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"x","DISPLAYNAME":"Sales","externalId":"e1",
		"members":[{"value":%q,"display":"one"},{"value":"x"},{"value":%q,"$ref":null},{"value":%q},{"value":5},{"value":%q}]}`,
		u1, u2, u1, strings.ToUpper(u2))))
	if err != nil {
		t.Fatal(err)
	}
	if g.ID != "" || g.DisplayName != "Sales" || g.ExternalID != "e1" || !slices.Equal(g.Members, []string{u1, u2}) {
		t.Fatalf("got %+v", g)
	}

	if _, err := DecodeGroup([]byte(`{"externalId":"e"}`)); err == nil {
		t.Fatal("a group without displayName was accepted")
	} else {
		wantError(t, err, 400, "invalidValue")
	}
	_, err = DecodeGroup([]byte(`{"displayName":"` + strings.Repeat("x", MaxString+1) + `"}`))
	wantError(t, err, 400, "invalidValue")

	var b strings.Builder
	b.WriteString(`{"displayName":"big","members":[`)
	for i := range MaxMembers + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{}`)
	}
	b.WriteString(`]}`)
	_, err = DecodeGroup([]byte(b.String()))
	wantError(t, err, 400, "invalidValue")
}

// The JSON this package reads, by file, and why it is read tolerantly. This
// package is the server's one exception to strict request decoding
// (server/internal/api's TestEveryRequestBodyIsDecodedStrictly reads package
// api only): a SCIM client sends attributes, schemas and extensions this
// server does not keep, and spells structural names in any case (RFC 7643
// § 2.1), so a strict decoder would refuse every provider. Every decode goes
// through decode.go's two helpers, and nothing here refuses an unknown field.
var tolerantDecodes = map[string]struct {
	count int
	why   string
}{
	"decode.go": {2, "decodeTolerant and objectEntries, through which every SCIM body, value and filter string is read"},
}

func TestTheOneTolerantDecoder(t *testing.T) {
	t.Parallel()
	decode := regexp.MustCompile(`json\.(Unmarshal|NewDecoder)\(`)
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources to scan: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "DisallowUnknownFields") {
			t.Errorf("%s refuses unknown fields: SCIM bodies are read tolerantly", f)
		}
		if n, want := len(decode.FindAllIndex(src, -1)), tolerantDecodes[f].count; n != want {
			t.Errorf("%s decodes JSON %d time(s), %d expected: read through decodeTolerant or objectEntries", f, n, want)
		}
	}
}

func TestNamesKeepTheJoinersAndRefuseTheOverrides(t *testing.T) {
	t.Parallel()
	persian := "\u0645\u06cc\u200c\u0631\u0648\u062f"          // "mi-ravad", with ZERO WIDTH NON-JOINER
	family := "Ann \U0001F468\u200d\U0001F469\u200d\U0001F467" // a family emoji, joined by ZERO WIDTH JOINER
	for _, name := range []string{persian, family} {
		body, _ := json.Marshal(map[string]any{"userName": name, "displayName": name, "name": map[string]any{"givenName": name}})
		u, err := DecodeUser(body)
		if err != nil || u.UserName != name || u.DisplayName != name || u.GivenName != name {
			t.Errorf("%q: %+v %v", name, u, err)
		}
		u, err = patchUser(t, User{UserName: "a"}, patchOf(`{"op":"replace","value":`+string(body)+`}`))
		if err != nil || u.UserName != name || u.DisplayName != name || u.GivenName != name {
			t.Errorf("patched %q: %+v %v", name, u, err)
		}
	}
	for _, r := range []rune{'\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069', '\u200b', '\u200e', '\ufeff'} {
		bad := "evil" + string(r) + "txt.exe"
		for _, attr := range []string{"userName", "displayName"} {
			fields := map[string]any{"userName": "a", attr: bad}
			body, _ := json.Marshal(fields)
			_, err := DecodeUser(body)
			wantError(t, err, 400, "invalidValue")
		}
	}
}

// A name with no visible character, of nothing but blanks, joiners and the
// Hangul and Braille fillers that render empty, is refused as a userName or
// a group's displayName; as a person's displayName it is dropped as if not
// sent, so the rest of the request (a leaver's active:false) still applies.
// A name with any visible character among them is kept.
func TestANameNeedsAVisibleCharacter(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ㅤ", "ᅟᅠ", "ﾠ", "⠀⠀", " ㅤ ", "\u200d⠀", " ⠀", " ", "\t"} {
		body, _ := json.Marshal(map[string]any{"userName": name})
		_, err := DecodeUser(body)
		wantError(t, err, 400, "invalidValue")
		_, err = patchUser(t, User{UserName: "ann"}, patchOf(`{"op":"replace","path":"userName","value":`+string(mustJSON(t, name))+`}`))
		wantError(t, err, 400, "invalidValue")

		body, _ = json.Marshal(map[string]any{"userName": "ann", "displayName": name, "active": false})
		u, err := DecodeUser(body)
		if err != nil || u.DisplayName != "" || u.Sent.Has(AttrDisplayName) || u.Active == nil || *u.Active {
			t.Fatalf("a blank displayName %q sent with active:false: %+v %v", name, u, err)
		}
		before := User{UserName: "ann", DisplayName: "Ann", Active: boolPtr(true)}
		u, err = patchUser(t, before, patchOf(`{"op":"replace","path":"displayName","value":`+string(mustJSON(t, name))+`},`+
			`{"op":"replace","path":"active","value":false}`))
		if err != nil || u.DisplayName != "Ann" || u.Sent.Has(AttrDisplayName) || *u.Active {
			t.Fatalf("a patch of a blank displayName %q and active:false: %+v %v", name, u, err)
		}
		u, err = patchUser(t, before, patchOf(`{"op":"replace","value":{"displayName":`+string(mustJSON(t, name))+`,"active":false}}`))
		if err != nil || u.DisplayName != "Ann" || u.Sent.Has(AttrDisplayName) || *u.Active {
			t.Fatalf("a path-less patch of a blank displayName %q and active:false: %+v %v", name, u, err)
		}
		body, _ = json.Marshal(map[string]any{"displayName": name})
		_, err = DecodeGroup(body)
		wantError(t, err, 400, "invalidValue")
		_, err = patchGroup(t, Group{DisplayName: "Sales"}, patchOf(`{"op":"replace","path":"displayName","value":`+string(mustJSON(t, name))+`}`))
		wantError(t, err, 400, "invalidValue")
	}
	for _, name := range []string{"Annㅤ", "⠀A", "ᄀ"} {
		body, _ := json.Marshal(map[string]any{"userName": name, "displayName": name})
		if u, err := DecodeUser(body); err != nil || u.UserName != name || u.DisplayName != name {
			t.Errorf("%q: %+v %v", name, u, err)
		}
	}
	if u, err := DecodeUser([]byte(`{"userName":"ann","displayName":""}`)); err != nil || u.DisplayName != "" {
		t.Errorf("an empty displayName: %+v %v", u, err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
