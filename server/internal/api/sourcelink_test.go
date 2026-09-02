package api

import (
	"fmt"
	"net/http"
	"testing"
)

func uploadEncoded(t *testing.T, h http.Handler, token, id, name, body, srcSHA, profile string) {
	t.Helper()
	path := fmt.Sprintf("/api/shares/%s/files/%s?sourceSha256=%s&encodeProfile=%s",
		id, name, srcSHA, profile)
	rec := doReq(t, h, "PUT", path, token, body)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
}

func linkBySource(t *testing.T, h http.Handler, token, id, name, srcSHA, profile string) int {
	t.Helper()
	body := fmt.Sprintf(`{"path":%q,"sourceSha256":%q,"encodeProfile":%q}`, name, srcSHA, profile)
	return doReq(t, h, "POST", "/api/shares/"+id+"/encoded", token, body).Code
}

const srcHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// The whole point: a second share of the same source skips the encode AND the
// upload, because the server already holds the answer.
func TestLinkBySourceReusesAPreviousEncode(t *testing.T) {
	h := newTestAPI(t)
	first := createShare(t, h, "first")
	uploadEncoded(t, h, testToken, first, "clip.mp4", "encoded bytes", srcHash, "h264-1920-30")

	second := createShare(t, h, "second")
	if code := linkBySource(t, h, testToken, second, "clip.mp4", srcHash, "h264-1920-30"); code != http.StatusCreated {
		t.Fatalf("link by source = %d, want 201", code)
	}
}

// THE security case. The claim is unverifiable, so it must bind only to the
// account that made it: otherwise a guest could point a source hash the owner
// possesses at arbitrary content and have the owner's next share serve it.
func TestAnEncodeClaimNeverCrossesAccounts(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	bob := seedUser(t, um, "bob")

	evil := createShareAs(t, h, bob, `{"name":"bobs"}`)
	uploadEncoded(t, h, bob, evil, "clip.mp4", "attacker content", srcHash, "h264-1920-30")

	mine := createShareAs(t, h, alice, `{"name":"alices"}`)
	code := linkBySource(t, h, alice, mine, "clip.mp4", srcHash, "h264-1920-30")
	if code == http.StatusCreated {
		t.Fatal("another account's claim satisfied this one: content could be published under the wrong name")
	}
	if code != http.StatusNotFound {
		t.Errorf("link = %d, want 404", code)
	}
}

// The profile is part of the key, so settings that changed produce a miss
// rather than silently serving an encode made under the old ones.
func TestADifferentProfileMisses(t *testing.T) {
	h := newTestAPI(t)
	first := createShare(t, h, "first")
	uploadEncoded(t, h, testToken, first, "clip.mp4", "encoded bytes", srcHash, "old")
	second := createShare(t, h, "second")
	if code := linkBySource(t, h, testToken, second, "clip.mp4", srcHash, "new"); code != http.StatusNotFound {
		t.Fatalf("link with a different profile = %d, want 404", code)
	}
}

func TestSourceMetaIsValidated(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "s")
	// A hash with no profile cannot be matched safely.
	body := fmt.Sprintf(`{"path":"a.mp4","sourceSha256":%q}`, srcHash)
	if rec := doReq(t, h, "POST", "/api/shares/"+id+"/encoded", testToken, body); rec.Code != http.StatusBadRequest {
		t.Errorf("hash without profile = %d, want 400", rec.Code)
	}
	// Not hex, wrong length, non-printable profile.
	for _, b := range []string{
		`{"path":"a.mp4","sourceSha256":"zzzz","encodeProfile":"p"}`,
		fmt.Sprintf(`{"path":"a.mp4","sourceSha256":%q,"encodeProfile":"a b"}`, srcHash),
	} {
		if rec := doReq(t, h, "POST", "/api/shares/"+id+"/encoded", testToken, b); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", b, rec.Code)
		}
	}
	// The upload route validates the same way.
	path := "/api/shares/" + id + "/files/a.mp4?sourceSha256=nothex&encodeProfile=p"
	if rec := doReq(t, h, "PUT", path, testToken, "x"); rec.Code != http.StatusBadRequest {
		t.Errorf("upload with a bad source hash = %d, want 400", rec.Code)
	}
}

// An ordinary upload carries no claim and is unaffected.
func TestAnOrdinaryUploadMakesNoClaim(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "s")
	uploadGetSlug(t, h, id, "a.txt", "plain")
	second := createShare(t, h, "s2")
	if code := linkBySource(t, h, testToken, second, "a.txt", srcHash, "p"); code != http.StatusNotFound {
		t.Errorf("link = %d, want 404", code)
	}
}
