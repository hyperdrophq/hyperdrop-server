package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Go's ServeMux percent-decodes a `{id}` wildcard AFTER matching, so a route
// that believes it holds one path segment can be handed a slash or a dot
// segment. These are the end-to-end forms of that.

func TestPublicRoutesRejectAnEncodedSlashInTheDropID(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "mine")
	for _, path := range []string{
		"/drop/" + id + "%2Ffiles",
		"/zip/" + id + "%2Ffiles",
		"/drop/..%2F..%2Fetc",
		"/drop/" + id + "%2Ffiles/status",
	} {
		rec := doReq(t, h, "GET", path, "", "")
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
}

// The full attack: plant a meta.json inside your own drop's files/
// directory naming somebody else's drop, then address `<yours>/files` as if
// it were a drop. Downstream, setAccessCookie mints from the drop record's
// OWN id, so a forged record used to yield a server-signed cookie unlocking
// the victim's password-protected drop.
func TestForgedMetaCannotMintAnotherDropsAccessCookie(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	mallory := seedUser(t, um, "mallory")

	victimHash, err := bcrypt.GenerateFromPassword([]byte("victim-secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	victim := createDropAs(t, h, testToken,
		fmt.Sprintf(`{"name":"victim","password":%q}`, "victim-secret"))

	mine := createDropAs(t, h, mallory, `{"name":"mine"}`)
	forged := fmt.Sprintf(
		`{"id":%q,"name":"pwned","owner":"mallory","passwordGen":0,"passwordHash":%q}`,
		victim, string(victimHash))
	rec := doReq(t, h, "PUT", "/api/drops/"+mine+"/files/meta.json", mallory, forged)
	if rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("upload forged meta: %d %s", rec.Code, rec.Body)
	}

	// Addressing the planted meta must 404, and must therefore hand out no
	// cookie at all.
	rec = doReq(t, h, "GET", "/drop/"+mine+"%2Ffiles?pw=victim-secret", "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET forged drop = %d, want 404", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, "hd_") {
			t.Fatalf("forged drop minted an access cookie %q", c.Name)
		}
	}

	// And the victim's drop is still gated.
	rec = doReq(t, h, "GET", "/drop/"+victim, "", "")
	if rec.Code == http.StatusOK && !strings.Contains(rec.Body.String(), "password") {
		t.Errorf("victim drop served without its password form: %d", rec.Code)
	}
}

// The same planted meta reached through an authenticated mutation: writeMeta
// used to persist to the ID the FILE claimed, overwriting the victim's
// meta.json — stripping its password and transferring ownership.
func TestForgedMetaCannotOverwriteAnotherDrop(t *testing.T) {
	h, um, st := newMultiUserAPI(t)
	mallory := seedUser(t, um, "mallory")
	victim := createDropAs(t, h, testToken, `{"name":"victim","password":"victim-secret"}`)
	mine := createDropAs(t, h, mallory, `{"name":"mine"}`)

	forged := fmt.Sprintf(`{"id":%q,"name":"pwned","owner":"mallory"}`, victim)
	if rec := doReq(t, h, "PUT", "/api/drops/"+mine+"/files/meta.json", mallory, forged); rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("upload forged meta: %d %s", rec.Code, rec.Body)
	}

	rec := doReq(t, h, "PATCH", "/api/drops/"+mine+"%2Ffiles", mallory, `{"removePassword":true}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("PATCH forged drop = %d, want 404", rec.Code)
	}

	sh, err := st.DB.Drop(victim)
	if err != nil {
		t.Fatalf("victim drop gone: %v", err)
	}
	if sh.Name != "victim" || sh.Owner != "admin" || sh.PasswordHash == "" {
		t.Errorf("victim drop was modified: name=%q owner=%q hasPassword=%v",
			sh.Name, sh.Owner, sh.PasswordHash != "")
	}
}
