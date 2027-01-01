package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// The share password form is one a password manager recognises: a form
// with one current-password field and a submit button, so a manager offers
// a password it saved for the share and fills it.
func TestTheSharePasswordFormAsksForACurrentPassword(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"Locked","password":"letmein-share"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)
	doReq(t, h, "PUT", "/api/shares/"+created.ID+"/files/a.txt", testToken, "hello")

	rec = doReq(t, h, "GET", "/share/"+created.ID, "", "")
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "password-protected") {
		t.Fatalf("share page = %d, body starts %q", rec.Code, body[:min(len(body), 60)])
	}
	if !strings.Contains(body, `<form method="post"`) || !strings.Contains(body, `<button type="submit">`) {
		t.Fatalf("password page is not a form with a submit button: %s", body)
	}
	if got := strings.Count(body, `type="password"`); got != 1 {
		t.Fatalf("password fields = %d, want 1", got)
	}
	if !strings.Contains(body, `type="password" name="password" placeholder="Password" autocomplete="current-password"`) {
		t.Fatalf("password field carries no current-password hint: %s", body)
	}
}
