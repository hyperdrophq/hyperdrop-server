package api

import (
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// A listing searched for a share's link, or for the link of one of its
// files, answers that share alone, to its owner and nobody else, among the
// kind listed.
func TestAListingSearchedForALinkAnswersItsShare(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice, bob := seedUser(t, um, "alice"), seedUser(t, um, "bob")
	wanted := createShareAs(t, h, alice, `{"name":"quarterly"}`)
	uploadFile(t, h, alice, wanted, "q3.txt", "numbers")
	createShareAs(t, h, alice, `{"name":"other"}`)
	inbox := createShareAs(t, h, alice, `{"name":"drop here","receive":true}`)

	type listing struct {
		Shares []struct {
			ID     string `json:"id"`
			People int    `json:"people"`
			Files  []struct {
				Slug    string `json:"slug"`
				FileKey string `json:"fileKey"`
			} `json:"files"`
		} `json:"shares"`
		Total int `json:"total"`
	}
	list := func(token, query string) listing {
		t.Helper()
		rec := doReq(t, h, "GET", "/api/shares?"+query, token, "")
		if rec.Code != 200 {
			t.Fatalf("GET /api/shares?%s = %d %s", query, rec.Code, rec.Body)
		}
		var out listing
		unmarshal(t, rec, &out)
		return out
	}
	only := func(what string, got listing, want string) {
		t.Helper()
		switch {
		case want == "" && (got.Total != 0 || len(got.Shares) != 0):
			t.Errorf("%s: %d rows, total %d; want none", what, len(got.Shares), got.Total)
		case want != "" && (got.Total != 1 || len(got.Shares) != 1 || got.Shares[0].ID != want):
			t.Errorf("%s: %+v, total %d; want %s alone", what, got.Shares, got.Total, want)
		}
	}
	link := "q=https%3A%2F%2Fshare.example.com%2Fshare%2F" + wanted
	only("the owner", list(alice, link), wanted)
	only("someone else", list(bob, link), "")
	only("the second page", list(alice, link+"&offset=1"), "")
	only("among inboxes", list(alice, link+"&kind=receive"), "")
	only("an inbox's link among shares", list(alice, "q=https%3A%2F%2Fshare.example.com%2Freceive%2F"+inbox), "")
	only("an inbox's link among inboxes", list(alice, "kind=receive&q=https%3A%2F%2Fshare.example.com%2Freceive%2F"+inbox), inbox)
	only("a link that names nothing", list(alice, "q=https%3A%2F%2Fshare.example.com%2Fshare%2FzzzzzzzzzzzzzzzZ"), "")

	slug := list(alice, link).Shares[0].Files[0].Slug
	if rec := doReq(t, h, "POST", "/api/shares/"+wanted+"/file-links", alice, `{"slugs":["`+slug+`"]}`); rec.Code != 200 {
		t.Fatalf("file link = %d %s", rec.Code, rec.Body)
	}
	rec := doReq(t, h, "GET", "/api/shares/"+wanted, alice, "")
	var whole struct {
		Files []struct {
			FileKey string `json:"fileKey"`
		} `json:"files"`
	}
	unmarshal(t, rec, &whole)
	if len(whole.Files) != 1 || whole.Files[0].FileKey == "" {
		t.Fatalf("no file key in %s", rec.Body)
	}
	made := whole.Files[0]
	fileLink := "q=https%3A%2F%2Fshare.example.com%2Ff%2F" + made.FileKey
	only("the file's own link", list(alice, fileLink), wanted)
	only("the file's own link, someone else", list(bob, fileLink), "")

	// The row carries the share's people count like every listing row.
	if err := um.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, res, err := um.PutGrants(wanted, []metadb.GrantInput{{Kind: metadb.GrantUser, Name: "bob"}},
		metadb.GrantOpts{By: "alice", Now: time.Now()}); err != nil {
		t.Fatal(err)
	} else if len(res) != 1 || res[0].Outcome != "added" {
		t.Fatalf("grant results: %+v", res)
	}
	if got := list(alice, link).Shares[0].People; got != 1 {
		t.Fatalf("the link search row of a share with one person answers people = %d, want 1", got)
	}

	// Words still search by name.
	only("a name", list(alice, "q=quarter"), wanted)
}
