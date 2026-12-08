package scim

import (
	"slices"
	"testing"
)

// A body marks the attributes it carried, and nothing else: Okta's PUT,
// which carries no externalId and no displayName, leaves both unmarked.
func TestABodyMarksWhatItCarried(t *testing.T) {
	t.Parallel()
	u, err := DecodeUser([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"x",
		"userName":"ann@example.com","name":{"givenName":"Ann","familyName":"Lee"},
		"emails":[{"primary":true,"value":"ann@example.com","type":"work"}],"active":true}`))
	if err != nil {
		t.Fatal(err)
	}
	want := AttrUserName | AttrGivenName | AttrFamilyName | AttrEmail | AttrActive
	if u.Sent != want {
		t.Fatalf("sent = %b, want %b", u.Sent, want)
	}

	u, err = DecodeUser([]byte(`{"userName":"a","externalId":null,"displayName":"","name":{"givenName":5},"emails":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := AttrUserName | AttrExternalID | AttrDisplayName | AttrEmail; u.Sent != want {
		t.Fatalf("null, empty and a dropped name part: sent = %b, want %b", u.Sent, want)
	}

	u, err = DecodeUser([]byte(`{"userName":"a","externalId":5}`))
	if err != nil || u.Sent != AttrUserName || u.BadExternalID == nil {
		t.Fatalf("an externalId of the wrong type: %+v, %v; want it held back", u, err)
	}

	g, err := DecodeGroup([]byte(`{"displayName":"Sales"}`))
	if err != nil || g.Sent != AttrDisplayName {
		t.Fatalf("a group without externalId or members: %+v, %v", g, err)
	}
	g, err = DecodeGroup([]byte(`{"displayName":"Sales","externalId":"g1","members":[]}`))
	if err != nil || g.Sent != AttrDisplayName|AttrExternalID|AttrMembers || len(g.Members) != 0 {
		t.Fatalf("a group with an empty members list: %+v, %v", g, err)
	}
}

// A patch marks what it set or cleared: a remove marks its attribute sent
// empty, and a dropped value marks nothing.
func TestAPatchMarksWhatItTouched(t *testing.T) {
	t.Parallel()
	u, err := patchUser(t, baseUser(), patchOf(`{"op":"remove","path":"displayName"}`))
	if err != nil || u.DisplayName != "" || u.Sent != AttrDisplayName {
		t.Fatalf("remove displayName: %+v, %v", u, err)
	}
	u, err = patchUser(t, baseUser(), patchOf(`{"op":"replace","value":{"active":false,"name.givenName":7}}`))
	if err != nil || u.Sent != AttrActive || u.GivenName != "Ann" {
		t.Fatalf("a disable beside a dropped name part: %+v, %v", u, err)
	}
	u, err = patchUser(t, baseUser(), patchOf(`{"op":"remove","path":"name"}`))
	if err != nil || u.Sent != AttrGivenName|AttrFamilyName|AttrFormatted {
		t.Fatalf("remove name: %+v, %v", u, err)
	}
	g, err := patchGroup(t, Group{DisplayName: "Sales", ExternalID: "g1"}, patchOf(`{"op":"add","path":"members","value":[]}`))
	if err != nil || g.Sent != AttrMembers {
		t.Fatalf("add members: %+v, %v", g, err)
	}
}

// Merge sets what was sent and keeps what was not.
func TestMergeKeepsWhatWasNotSent(t *testing.T) {
	t.Parallel()
	u := baseUser()
	sent, err := DecodeUser([]byte(`{"userName":"ann@example.com","name":{"givenName":"Annie"},"active":false}`))
	if err != nil {
		t.Fatal(err)
	}
	u.Merge(sent)
	if u.ExternalID != "e-ann" || u.DisplayName != "Ann" || u.FamilyName != "Lee" || u.Email != "ann@example.com" ||
		u.GivenName != "Annie" || u.Active == nil || *u.Active {
		t.Fatalf("merged %+v", u)
	}
	g := Group{ID: "keep", DisplayName: "Sales", ExternalID: "g1", Members: []string{"m1"}}
	sentG, err := DecodeGroup([]byte(`{"displayName":"Sales EMEA"}`))
	if err != nil {
		t.Fatal(err)
	}
	g.Merge(sentG)
	if g.ID != "keep" || g.DisplayName != "Sales EMEA" || g.ExternalID != "g1" || !slices.Equal(g.Members, []string{"m1"}) {
		t.Fatalf("merged group %+v", g)
	}
	sentG, _ = DecodeGroup([]byte(`{"displayName":"Sales","externalId":null,"members":null}`))
	g.Merge(sentG)
	if g.ExternalID != "" || len(g.Members) != 0 {
		t.Fatalf("a group PUT sending externalId and members empty: %+v", g)
	}
}
