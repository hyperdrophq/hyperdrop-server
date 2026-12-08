package scim

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// roundTrip is v as a client reads it: encoded, then decoded generically.
func roundTrip(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAnswers(t *testing.T) {
	t.Parallel()
	base := "https://share.example.com/scim/v2"
	created := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	id := newUUIDv4()

	t.Run("a user", func(t *testing.T) {
		u := User{ID: id, ExternalID: "e1", UserName: "ann@example.com", DisplayName: "Ann", GivenName: "Ann",
			FamilyName: "Lee", Email: "ann@example.com", Active: boolPtr(false)}
		got := roundTrip(t, UserJSON(u, Meta{ResourceType: "User", Location: base + "/Users/" + id, Created: created, LastModified: created}))
		if s, _ := got["schemas"].([]any); len(s) != 1 || s[0] != SchemaUser {
			t.Errorf("schemas = %v", got["schemas"])
		}
		if got["id"] != id || got["userName"] != "ann@example.com" || got["externalId"] != "e1" || got["displayName"] != "Ann" {
			t.Errorf("got %v", got)
		}
		if a, ok := got["active"].(bool); !ok || a {
			t.Errorf("active = %#v, want the boolean false", got["active"])
		}
		meta, _ := got["meta"].(map[string]any)
		if meta["location"] != base+"/Users/"+id || meta["resourceType"] != "User" || meta["created"] != "2026-12-08T10:00:00Z" {
			t.Errorf("meta = %v", meta)
		}
		name, _ := got["name"].(map[string]any)
		if name["givenName"] != "Ann" || name["familyName"] != "Lee" {
			t.Errorf("name = %v", name)
		}
		emails, _ := got["emails"].([]any)
		if len(emails) != 1 || emails[0].(map[string]any)["value"] != "ann@example.com" || emails[0].(map[string]any)["primary"] != true {
			t.Errorf("emails = %v", emails)
		}

		bare := roundTrip(t, UserJSON(User{ID: id, UserName: "a"}, Meta{}))
		if bare["active"] != true {
			t.Errorf("a user whose active was never sent answers active %v", bare["active"])
		}
		for _, absent := range []string{"externalId", "displayName", "name", "emails"} {
			if _, ok := bare[absent]; ok {
				t.Errorf("an empty %s is answered", absent)
			}
		}
	})

	t.Run("a group", func(t *testing.T) {
		g := Group{ID: id, DisplayName: "Sales", Members: []string{"m1", "m2"}}
		got := roundTrip(t, GroupJSON(g, Meta{ResourceType: "Group", Location: base + "/Groups/" + id}, true))
		if s, _ := got["schemas"].([]any); len(s) != 1 || s[0] != SchemaGroup {
			t.Errorf("schemas = %v", got["schemas"])
		}
		members, _ := got["members"].([]any)
		if len(members) != 2 || members[1].(map[string]any)["value"] != "m2" {
			t.Errorf("members = %v", got["members"])
		}
		without := roundTrip(t, GroupJSON(g, Meta{}, false))
		if _, ok := without["members"]; ok {
			t.Error("members answered when excluded")
		}
		empty := roundTrip(t, GroupJSON(Group{ID: id, DisplayName: "E"}, Meta{}, true))
		if m, ok := empty["members"].([]any); !ok || len(m) != 0 {
			t.Errorf("a group with no members answers members %#v", empty["members"])
		}
	})

	t.Run("a list", func(t *testing.T) {
		got := roundTrip(t, ListJSON([]map[string]any{{"id": "a"}, {"id": "b"}}, 7, 3))
		if s, _ := got["schemas"].([]any); len(s) != 1 || s[0] != SchemaList {
			t.Errorf("schemas = %v", got["schemas"])
		}
		if got["totalResults"] != 7.0 || got["itemsPerPage"] != 2.0 || got["startIndex"] != 3.0 {
			t.Errorf("got %v", got)
		}
		if r, _ := got["Resources"].([]any); len(r) != 2 {
			t.Errorf("Resources = %v", got["Resources"])
		}
		b, _ := json.Marshal(ListJSON(nil, 0, 1))
		if !strings.Contains(string(b), `"Resources":[]`) || !strings.Contains(string(b), `"totalResults":0`) {
			t.Errorf("an empty list: %s", b)
		}
	})

	t.Run("an error", func(t *testing.T) {
		w := httptest.NewRecorder()
		WriteError(w, &Error{Status: 409, Type: "uniqueness", Detail: "userName is taken"})
		if w.Code != 409 || w.Header().Get("Content-Type") != "application/scim+json; charset=utf-8" {
			t.Fatalf("%d %q", w.Code, w.Header().Get("Content-Type"))
		}
		if !strings.Contains(w.Body.String(), `"status":"409"`) {
			t.Errorf("status is not a string: %s", w.Body)
		}
		got := roundTrip(t, json.RawMessage(w.Body.Bytes()))
		if s, _ := got["schemas"].([]any); len(s) != 1 || s[0] != SchemaError || got["scimType"] != "uniqueness" || got["detail"] != "userName is taken" {
			t.Errorf("got %v", got)
		}

		w = httptest.NewRecorder()
		WriteError(w, &Error{Status: 401})
		got = roundTrip(t, json.RawMessage(w.Body.Bytes()))
		if _, ok := got["scimType"]; ok || got["status"] != "401" || got["detail"] == "" {
			t.Errorf("an error with no scimType: %s", w.Body)
		}
	})

	t.Run("Write", func(t *testing.T) {
		w := httptest.NewRecorder()
		Write(w, 201, map[string]any{"a": 1})
		if w.Code != 201 || w.Header().Get("Content-Type") != "application/scim+json; charset=utf-8" || strings.TrimSpace(w.Body.String()) != `{"a":1}` {
			t.Errorf("%d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body)
		}
	})

	t.Run("ServiceProviderConfig", func(t *testing.T) {
		got := roundTrip(t, ServiceProviderConfig(base))
		if s, _ := got["schemas"].([]any); len(s) != 1 || s[0] != SchemaServiceProviderConfig {
			t.Errorf("schemas = %v", got["schemas"])
		}
		supported := func(k string) any { m, _ := got[k].(map[string]any); return m["supported"] }
		if supported("patch") != true {
			t.Error("patch is not supported")
		}
		for _, k := range []string{"bulk", "sort", "etag", "changePassword"} {
			if supported(k) != false {
				t.Errorf("%s.supported = %v", k, supported(k))
			}
		}
		filter, _ := got["filter"].(map[string]any)
		if filter["supported"] != true || filter["maxResults"] != float64(MaxCount) {
			t.Errorf("filter = %v", filter)
		}
		schemes, _ := got["authenticationSchemes"].([]any)
		if len(schemes) != 1 || schemes[0].(map[string]any)["type"] != "oauthbearertoken" {
			t.Errorf("authenticationSchemes = %v", schemes)
		}
	})

	t.Run("ResourceTypes and Schemas", func(t *testing.T) {
		rt := roundTrip(t, ResourceTypes(base))
		res, _ := rt["Resources"].([]any)
		if rt["totalResults"] != 2.0 || len(res) != 2 {
			t.Fatalf("ResourceTypes = %v", rt)
		}
		user := res[0].(map[string]any)
		if user["endpoint"] != "/Users" || user["schema"] != SchemaUser || user["schemas"].([]any)[0] != SchemaResourceType {
			t.Errorf("user resource type = %v", user)
		}
		if loc := user["meta"].(map[string]any)["location"]; loc != base+"/ResourceTypes/User" {
			t.Errorf("location = %v", loc)
		}
		sc := roundTrip(t, Schemas(base))
		res, _ = sc["Resources"].([]any)
		if len(res) != 2 || res[0].(map[string]any)["id"] != SchemaUser || res[1].(map[string]any)["id"] != SchemaGroup {
			t.Fatalf("Schemas = %v", sc)
		}
		var names []string
		for _, a := range res[0].(map[string]any)["attributes"].([]any) {
			names = append(names, a.(map[string]any)["name"].(string))
		}
		if strings.Join(names, ",") != "userName,name,displayName,emails,active" {
			t.Errorf("user attributes = %v", names)
		}
	})
}

// WriteList's answer reads as ListJSON's of the same resources, and an item
// that fails stops it there, unterminated.
func TestWriteListReadsAsListJSON(t *testing.T) {
	items := []map[string]any{{"id": "a", "members": []any{map[string]any{"value": "x"}}}, {"id": "b"}}
	for _, n := range []int{0, 1, 2} {
		rec := httptest.NewRecorder()
		if err := WriteList(rec, 7, 3, n, func(i int) (map[string]any, error) { return items[i], nil }); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/scim+json") {
			t.Fatalf("n=%d: %d %q", n, rec.Code, rec.Header().Get("Content-Type"))
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("n=%d: %q: %v", n, rec.Body, err)
		}
		want := roundTrip(t, ListJSON(items[:n], 7, 3))
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		if string(gb) != string(wb) {
			t.Errorf("n=%d:\n got %s\nwant %s", n, gb, wb)
		}
	}
	rec := httptest.NewRecorder()
	err := WriteList(rec, 2, 1, 2, func(i int) (map[string]any, error) {
		if i == 1 {
			return nil, errors.New("gone")
		}
		return items[i], nil
	})
	if err == nil || json.Valid(rec.Body.Bytes()) {
		t.Fatalf("a failed item = %v, body %q", err, rec.Body)
	}
}

// The kept email is answered with the type it was sent with, "work" when it
// came with none, so a client comparing its own user with the answer finds
// them equal.
func TestTheEmailTypeIsAnsweredAsSent(t *testing.T) {
	t.Parallel()
	typeOf := func(u User) any {
		emails, _ := roundTrip(t, UserJSON(u, Meta{}))["emails"].([]any)
		if len(emails) != 1 {
			t.Fatalf("emails = %v", emails)
		}
		return emails[0].(map[string]any)["type"]
	}
	for body, want := range map[string]string{
		`{"userName":"a","emails":[{"value":"a@x","type":"other","primary":true}]}`:                               "other",
		`{"userName":"a","emails":[{"value":"a@x","type":"work"}]}`:                                               "work",
		`{"userName":"a","emails":[{"value":"a@x"}]}`:                                                             "work",
		`{"userName":"a","emails":[{"value":"h@x","type":"home"},{"value":"a@x","type":"Other","primary":true}]}`: "Other",
		`{"userName":"a","emails":[{"value":"a@x","type":7}]}`:                                                    "work",
	} {
		u, err := DecodeUser([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if got := typeOf(u); got != want {
			t.Errorf("%s: type %v, want %q", body, got, want)
		}
	}
	u, err := patchUser(t, User{UserName: "a", Email: "a@x", EmailType: "other", Sent: 0}, patchOf(`{"op":"replace","path":"emails[type eq \"work\"].value","value":"w@x"}`))
	if err != nil || u.Email != "w@x" || u.EmailType != "work" || typeOf(u) != "work" {
		t.Fatalf("the work email by its path: %+v %v", u, err)
	}
	u, err = patchUser(t, User{UserName: "a", Email: "a@x", EmailType: "other"}, patchOf(`{"op":"remove","path":"emails"}`))
	if err != nil || u.Email != "" || u.EmailType != "" {
		t.Fatalf("emails removed: %+v %v", u, err)
	}
	var merged User
	merged.Merge(User{Email: "a@x", EmailType: "other", Sent: AttrEmail})
	if merged.EmailType != "other" {
		t.Fatalf("merge: %+v", merged)
	}
}
