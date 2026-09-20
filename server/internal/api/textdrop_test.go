package api

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func createTextDrop(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"name":"Note","text":true}`)
	if rec.Code != 201 {
		t.Fatalf("create text drop = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID   string `json:"id"`
		Text bool   `json:"text"`
	}
	unmarshal(t, rec, &out)
	if !out.Text {
		t.Fatalf("create response lacks text:true: %s", rec.Body)
	}
	return out.ID
}

func TestATextDropIsCreatedAloneOrNotAtAll(t *testing.T) {
	h := newTestAPI(t)
	createTextDrop(t, h)
	for name, body := range map[string]string{
		"catch":   `{"name":"n","text":true,"catch":true}`,
		"media":   `{"name":"n","text":true,"media":true}`,
		"listing": `{"name":"n","text":true,"listing":true}`,
		"entry":   `{"name":"n","text":true,"entry":"index.html"}`,
	} {
		if rec := doReq(t, h, "POST", "/api/drops", testToken, body); rec.Code != 400 {
			t.Errorf("%s: create = %d %s, want 400", name, rec.Code, rec.Body)
		}
	}
	// An ordinary drop reports no text field at all.
	id := createDrop(t, h, "plain")
	var row map[string]any
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+id, testToken, ""), &row)
	if _, ok := row["text"]; ok {
		t.Fatalf("an ordinary drop carries text: %v", row)
	}
}

func TestATextDropHoldsOneFileAndKeepsWhatItOpensAs(t *testing.T) {
	h := newTestAPI(t)
	id := createTextDrop(t, h)
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/note.txt", testToken, "hello"); rec.Code != 201 {
		t.Fatalf("first file = %d %s", rec.Code, rec.Body)
	}
	// A second path is refused; the same path is a re-upload; replaceAll under
	// a new name is the one content change a text drop takes.
	rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/other.txt", testToken, "x")
	if rec.Code != 409 || errCode(t, rec.Body.String()) != "text-drop" {
		t.Fatalf("second path = %d %s, want 409 text-drop", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/note.txt", testToken, "hello again"); rec.Code != 201 {
		t.Fatalf("re-upload = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/renamed.txt?replaceAll=1", testToken, "new"); rec.Code != 201 {
		t.Fatalf("replaceAll = %d %s", rec.Code, rec.Body)
	}
	var row struct {
		Files []struct{ Path string } `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+id, testToken, ""), &row)
	if len(row.Files) != 1 || row.Files[0].Path != "renamed.txt" {
		t.Fatalf("after replaceAll: %+v", row.Files)
	}
	// The file cannot be removed.
	rec = doReq(t, h, "DELETE", "/api/drops/"+id+"/files/renamed.txt", testToken, "")
	if rec.Code != 409 || errCode(t, rec.Body.String()) != "text-drop" {
		t.Fatalf("delete = %d %s, want 409 text-drop", rec.Code, rec.Body)
	}
	// What the link opens is settled; name, password and expiry are not.
	for name, body := range map[string]string{
		"listing": `{"listing":true}`,
		"media":   `{"media":true}`,
		"entry":   `{"entry":"renamed.txt"}`,
	} {
		rec := doReq(t, h, "PATCH", "/api/drops/"+id, testToken, body)
		if rec.Code != 409 || errCode(t, rec.Body.String()) != "text-drop" {
			t.Errorf("%s: patch = %d %s, want 409 text-drop", name, rec.Code, rec.Body)
		}
	}
	for name, body := range map[string]string{
		"name":     `{"name":"Renamed"}`,
		"password": `{"password":"pw"}`,
		"expiry":   `{"expiresInSeconds":3600}`,
	} {
		if rec := doReq(t, h, "PATCH", "/api/drops/"+id, testToken, body); rec.Code != 200 {
			t.Errorf("%s: patch = %d %s, want 200", name, rec.Code, rec.Body)
		}
	}
}

func TestABatchCannotWidenATextDrop(t *testing.T) {
	h := newTestAPI(t)
	id := createTextDrop(t, h)
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/note.txt", testToken, "hello"); rec.Code != 201 {
		t.Fatalf("first file = %d %s", rec.Code, rec.Body)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "b.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte("b"))
	tw.Close()
	req := httptest.NewRequest("POST", "/api/drops/"+id+"/batch", &buf)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/x-tar")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out struct {
		Code      string `json:"code"`
		Committed int    `json:"committed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 409 || out.Code != "text-drop" || out.Committed != 0 {
		t.Fatalf("batch = %d %s", rec.Code, rec.Body)
	}
}
