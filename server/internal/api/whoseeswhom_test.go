package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// settingsMap is GET /api/server/settings as the admin reads it, decoded
// loosely so a test sees which keys it carries.
func settingsMap(t *testing.T, h http.Handler) map[string]any {
	t.Helper()
	rec := doReqBare(t, h, "GET", "/api/server/settings", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The settings always carry who sees whom, nobody while it was never
// written, and the pause while it holds; who sees whom is set through PATCH
// with the route's step-up, and a value that is no mode is refused.
func TestSettingsCarryWhoSeesWhomAndPause(t *testing.T) {
	h, hd := newTestAPIParts(t)
	s := settingsMap(t, h)
	if s["whoSeesWhom"] != "nobody" {
		t.Errorf("a fresh server's settings carry whoSeesWhom %v, want nobody: %v", s["whoSeesWhom"], s)
	}
	if _, ok := s["sharingPaused"]; ok {
		t.Errorf("a fresh server's settings carry sharingPaused: %v", s)
	}
	rec := doReqBare(t, h, "PATCH", "/api/server/settings", testToken, `{"whoSeesWhom":"group"}`)
	wantStepUpRequired(t, "who sees whom without the step-up", rec)
	if _, asked, err := hd.db.WhoSeesWhomSetting(); err != nil || asked {
		t.Fatalf("a refused step-up wrote who sees whom (asked %v, %v)", asked, err)
	}
	rec = doReqBare(t, h, "PATCH", "/api/server/settings", testToken, `{"whoSeesWhom":"all","currentPassword":"`+testAdminPassword+`"}`)
	wantRefusal(t, "who sees whom all", rec, http.StatusBadRequest, "invalid")
	for _, mode := range []string{"group", "everyone", "nobody"} {
		rec = doReq(t, h, "PATCH", "/api/server/settings", testToken, `{"whoSeesWhom":"`+mode+`"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("who sees whom %s = %d %s", mode, rec.Code, rec.Body)
		}
		var out map[string]any
		unmarshal(t, rec, &out)
		if out["whoSeesWhom"] != mode {
			t.Fatalf("the PATCH answer after %s carries whoSeesWhom %v", mode, out["whoSeesWhom"])
		}
		if got := settingsMap(t, h)["whoSeesWhom"]; got != mode {
			t.Fatalf("settings after %s read %v", mode, got)
		}
	}
	if rec := doReq(t, h, "POST", "/api/server/sharing-pause", testToken, `{"paused":true}`); rec.Code != http.StatusOK {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body)
	}
	if got := settingsMap(t, h)["sharingPaused"]; got != true {
		t.Fatalf("settings while paused carry sharingPaused %v", got)
	}
	if rec := doReq(t, h, "POST", "/api/server/sharing-pause", testToken, `{"paused":false}`); rec.Code != http.StatusOK {
		t.Fatalf("resume = %d %s", rec.Code, rec.Body)
	}
	if _, ok := settingsMap(t, h)["sharingPaused"]; ok {
		t.Fatal("settings after Resume carry sharingPaused")
	}
}

// createAs is POST /api/users for name as token (with the seeded admin's
// step-up when token is testToken), decoded loosely.
func createAs(t *testing.T, h http.Handler, token, name string) map[string]any {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/users", token, `{"username":"`+name+`","quotaBytes":0}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s = %d %s", name, rec.Code, rec.Body)
	}
	var out map[string]any
	unmarshal(t, rec, &out)
	return out
}

// answerWith is POST /api/server/who-sees-whom/answer as token.
func answerWith(t *testing.T, h http.Handler, token, answer string) *httptest.ResponseRecorder {
	t.Helper()
	return doReqBare(t, h, "POST", "/api/server/who-sees-whom/answer", token, `{"answer":"`+answer+`","everyone":true}`)
}

// The create that takes a server from one account to two carries the
// question and its one-time answer; no other create does. The answer sets
// everyone with no step-up, once, and never for another token.
func TestTheSecondAccountsCreateCarriesTheQuestion(t *testing.T) {
	h, _ := newTestAPIParts(t)
	ann := createAs(t, h, testToken, "ann")
	answer, _ := ann["whoSeesWhomAnswer"].(string)
	if ann["askWhoSeesWhom"] != true || len(answer) != 43 {
		t.Fatalf("the second account's create = %v, want askWhoSeesWhom and a 43-character answer", ann)
	}
	ben := createAs(t, h, testToken, "ben")
	for _, k := range []string{"askWhoSeesWhom", "whoSeesWhomAnswer"} {
		if _, ok := ben[k]; ok {
			t.Errorf("the third account's create carries %s: %v", k, ben)
		}
	}
	if got := settingsMap(t, h)["whoSeesWhom"]; got != "nobody" {
		t.Fatalf("after the question whoSeesWhom = %v, want nobody", got)
	}
	rec := doReqBare(t, h, "POST", "/api/server/who-sees-whom/answer", testToken, `{"answer":"`+answer+`","everyone":false}`)
	wantRefusal(t, "an answer of everyone false", rec, http.StatusBadRequest, "invalid")
	rec = answerWith(t, h, testToken, answer)
	if rec.Code != http.StatusOK {
		t.Fatalf("the answer = %d %s", rec.Code, rec.Body)
	}
	var out map[string]any
	unmarshal(t, rec, &out)
	if out["whoSeesWhom"] != "everyone" || settingsMap(t, h)["whoSeesWhom"] != "everyone" {
		t.Fatalf("after the answer the settings read %v", out)
	}
	wantRefusal(t, "the same answer again", answerWith(t, h, testToken, answer), http.StatusNotFound, "not-found")
	wantRefusal(t, "an answer never minted", answerWith(t, h, testToken, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		http.StatusNotFound, "not-found")
}

// The answer is bound to the account and the token that made the create:
// another admin's token, and the same admin's other device, are answered
// as an answer that does not exist, and an answer presented by either is
// spent, as a download ticket is.
func TestTheAnswerIsBoundToTheCreatingToken(t *testing.T) {
	h, hd := newTestAPIParts(t)
	answer, _ := createAs(t, h, testToken, "ann")["whoSeesWhomAnswer"].(string)
	if answer == "" {
		t.Fatal("the second account's create carried no answer")
	}
	if _, _, err := hd.db.CreateUser("zed", "zed-password-1", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	confirmTOTPInStore(t, hd.db, "zed")
	zed, err := hd.db.MintToken("zed", "test")
	if err != nil {
		t.Fatal(err)
	}
	other, err := hd.db.MintToken(metadb.DefaultAdminName, "other device")
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "another admin's token", answerWith(t, h, zed, answer), http.StatusNotFound, "not-found")
	wantRefusal(t, "the admin's other device", answerWith(t, h, other, answer), http.StatusNotFound, "not-found")
	wantRefusal(t, "the creating token after another presented it", answerWith(t, h, testToken, answer),
		http.StatusNotFound, "not-found")
	if got := settingsMap(t, h)["whoSeesWhom"]; got != "nobody" {
		t.Fatalf("whoSeesWhom = %v after refused answers, want nobody", got)
	}
	ann, err := hd.db.MintToken("ann", "test")
	if err != nil {
		t.Fatal(err)
	}
	if rec := answerWith(t, h, ann, answer); rec.Code != http.StatusForbidden {
		t.Fatalf("a user presenting an answer = %d %s, want 403", rec.Code, rec.Body)
	}
}

// An answer lives whoAnswerFor, is spent by its first presentation, and the
// book refuses past its per-account and per-server bounds.
func TestTheAnswerBookExpiresAndIsBounded(t *testing.T) {
	var b whoAnswerBook
	now := time.Now()
	a, err := b.issue("admin", "t1", now)
	if err != nil {
		t.Fatal(err)
	}
	if b.spend(a, "admin", "t1", now.Add(whoAnswerFor)) {
		t.Fatal("an answer spent at its expiry")
	}
	if a, err = b.issue("admin", "t1", now); err != nil {
		t.Fatal(err)
	}
	if !b.spend(a, "admin", "t1", now.Add(whoAnswerFor-time.Second)) {
		t.Fatal("a live answer was refused to its own token")
	}
	for i := range whoAnswersPerUser {
		if _, err := b.issue("admin", "t1", now); err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
	}
	if _, err := b.issue("admin", "t1", now); !errors.Is(err, errTooManyWhoAnswers) {
		t.Fatalf("issue past the account's bound = %v, want errTooManyWhoAnswers", err)
	}
	for i := 0; len(b.m) < whoAnswersTotal; i++ {
		if _, err := b.issue("admin"+string(rune('a'+i%26))+string(rune('a'+i/26)), "t", now); err != nil {
			t.Fatalf("issue to fill the book: %v", err)
		}
	}
	if _, err := b.issue("someone-new", "t", now); !errors.Is(err, errTooManyWhoAnswers) {
		t.Fatalf("issue past the server's bound = %v, want errTooManyWhoAnswers", err)
	}
	if _, err := b.issue("someone-new", "t", now.Add(whoAnswerFor)); err != nil {
		t.Fatalf("issue once every answer ran out = %v, want the expired swept", err)
	}
}

// The Yes applies only while who sees whom still reads nobody: a mode an
// administrator chose after the create stands, the answer is refused 409
// who-sees-whom-changed and is spent all the same.
func TestTheAnswerDoesNotOverwriteALaterChoice(t *testing.T) {
	h, _ := newTestAPIParts(t)
	answer, _ := createAs(t, h, testToken, "ann")["whoSeesWhomAnswer"].(string)
	if rec := doReq(t, h, "PATCH", "/api/server/settings", testToken, `{"whoSeesWhom":"group"}`); rec.Code != http.StatusOK {
		t.Fatalf("who sees whom group = %d %s", rec.Code, rec.Body)
	}
	rec := answerWith(t, h, testToken, answer)
	wantRefusal(t, "the answer after a later choice", rec, http.StatusConflict, "who-sees-whom-changed")
	if !strings.Contains(rec.Body.String(), "Who people can share with was changed after this person was added. Change it in Team settings.") {
		t.Errorf("the refusal's words = %s", rec.Body)
	}
	if got := settingsMap(t, h)["whoSeesWhom"]; got != "group" {
		t.Fatalf("whoSeesWhom = %v after the refused answer, want group", got)
	}
	if rec := doReq(t, h, "PATCH", "/api/server/settings", testToken, `{"whoSeesWhom":"nobody"}`); rec.Code != http.StatusOK {
		t.Fatalf("who sees whom nobody = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "the refused answer again", answerWith(t, h, testToken, answer), http.StatusNotFound, "not-found")
}
