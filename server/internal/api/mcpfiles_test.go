package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

const testFilesExt = "io.modelcontextprotocol/files"
const testReplaceFile = "replace_file_content"

// fileRPC sends a modern request through the real transport, including
// the repeated metadata a connector sends on the retry.
func fileRPC(t *testing.T, h http.Handler, endpoint, agent, method string, upload bool, params map[string]any) map[string]any {
	t.Helper()
	caps := map[string]any{}
	if upload {
		caps["extensions"] = map[string]any{testFilesExt: map[string]any{"upload": map[string]any{}}}
	}
	params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": mcpModern, "io.modelcontextprotocol/clientCapabilities": caps}
	headers := []string{"MCP-Protocol-Version", mcpModern, "Mcp-Method", method}
	if method == "tools/call" {
		headers = append(headers, "Mcp-Name", params["name"].(string))
	}
	body := toolJSON(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	rec := doJSON(t, h, "POST", endpoint, agent, string(body), headers...)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(rec.Code, err)
	}
	return out
}

func TestMCPFilesNegotiation(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	discovery := fileRPC(t, h, "/mcp", a, "server/discover", false, map[string]any{})
	if !bytes.Contains(toolJSON(discovery), []byte(testFilesExt)) {
		t.Fatal("no Files capability")
	}
	for _, support := range []bool{false, true, false} {
		list := fileRPC(t, h, "/mcp", a, "tools/list", support, map[string]any{})
		raw := string(toolJSON(list))
		if list["result"].(map[string]any)["cacheScope"] != "private" {
			t.Fatal("shared cache for client-specific schema")
		}
		if !strings.Contains(raw, testReplaceFile) || strings.Contains(raw, "x-mcp-file") != support {
			t.Fatalf("wrong tool schema for upload=%t", support)
		}
	}
}

func TestMCPFileTextReplacement(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"docs","folder":true,"files":[{"path":"data/a.csv","size":3},{"path":"b.txt","size":4}]}`)
	uploadFile(t, h, token, id, "data/a.csv", "old")
	uploadFile(t, h, token, id, "b.txt", "keep")
	link := mustTool(t, h, a, "file_link", `{"share_id":"`+id+`","paths":["data/a.csv"]}`)["links"].([]any)[0].(map[string]any)["download_url"].(string)
	text := "  名,price\r\nTea,2\r\n"
	args := map[string]any{"id": id, "path": "data/a.csv", "text": text, "overwrite": true}
	got := mustTool(t, h, a, testReplaceFile, string(toolJSON(args)))
	if got["file_count"] != float64(2) || got["file"] != "data/a.csv" {
		t.Fatal(got)
	}
	rec := doReq(t, h, "GET", strings.TrimPrefix(link, agentTestBase), token, "")
	if rec.Body.String() != text {
		t.Fatal("link lost or content changed", rec.Code)
	}
	for _, path := range []string{"missing", "../b.txt", "data/../b.txt", ""} {
		args["path"] = path
		if _, refused := callTool(t, h, a, testReplaceFile, string(toolJSON(args))); !refused {
			t.Fatal("accepted", path)
		}
	}
	note := mustTool(t, h, a, "share_text", `{"name":"Note","text":"keep"}`)
	args["id"], args["path"] = note["id"], note["file"]
	if _, refused := callTool(t, h, a, testReplaceFile, string(toolJSON(args))); !refused {
		t.Fatal("bypassed note editor")
	}
}

func TestMCPFileBinaryReplacement(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	other := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"binary"}`)
	uploadFile(t, h, token, id, "raw.bin", "old")
	read := func() string {
		share := mustTool(t, h, a, "show_share", `{"id":"`+id+`"}`)
		return doReq(t, h, "GET", strings.TrimPrefix(share["download_url"].(string), agentTestBase), token, "").Body.String()
	}
	endpoint := "/mcp/" + strings.Repeat("a", 32)
	data := string([]byte{0xff, 0, 0x1a, 0x80, '\n', '+'})
	file := map[string]any{"id": "f", "size": len(data), "mimeType": "application/octet-stream", "name": "different.bin"}
	args := map[string]any{"id": id, "path": "raw.bin", "overwrite": true, "file": file}
	params := map[string]any{"name": testReplaceFile, "arguments": args}
	send := func(agent string, support bool) map[string]any {
		return fileRPC(t, h, endpoint, agent, "tools/call", support, params)
	}
	if msg := send(a, false); !bytes.Contains(toolJSON(msg), []byte("-32021")) {
		t.Fatalf("undeclared upload %v", msg)
	}
	msg := send(a, true)
	result, _ := msg["result"].(map[string]any)
	if result["resultType"] != "input_required" || result["content"] != nil {
		t.Fatal("no upload request", msg["error"])
	}
	params["requestState"] = result["requestState"]
	target := result["_meta"].(map[string]any)[testFilesExt].(map[string]any)["uploads"].([]any)[0].(map[string]any)
	if target["fileId"] != "f" || target["credentials"] != "include" || target["path"] != "/uploads" {
		t.Fatal("unexpected upload target")
	}
	put := func(agent, body string) int {
		headers := []string{}
		for k, v := range target["headers"].(map[string]any) {
			headers = append(headers, k, v.(string))
		}
		return doJSON(t, h, "PUT", endpoint+target["path"].(string), agent, body, headers...).Code
	}
	if put(token, data) != 401 || put(other, data) < 400 {
		t.Fatal("accepted another connection")
	}
	if r := send(a, true)["result"].(map[string]any); r["isError"] != true {
		t.Fatal("accepted unconfirmed bytes")
	}
	if put(a, data) != 204 || put(a, data) < 400 {
		t.Fatal("expected one successful PUT")
	}
	if read() != "old" {
		t.Fatal("committed before retry")
	}
	if send(other, true)["error"] == nil {
		t.Fatal("another connection consumed the upload")
	}
	file["digest"] = nil
	if send(a, true)["error"] == nil {
		t.Fatal("accepted changed argument set")
	}
	delete(file, "digest")
	file["size"] = json.Number("6.0")
	args["path"] = "other.bin"
	if send(a, true)["error"] == nil {
		t.Fatal("changed target")
	}
	args["path"] = "raw.bin"
	params["name"] = "delete_share"
	if send(a, true)["error"] == nil {
		t.Fatal("changed tool")
	}
	params["name"] = testReplaceFile
	done := send(a, true)
	if r, _ := done["result"].(map[string]any); r["structuredContent"] == nil || read() != data {
		t.Fatal("binary mismatch", done)
	}
	if send(a, true)["error"] == nil {
		t.Fatal("replayed upload")
	}
}

func TestMCPFileLimits(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"limits"}`)
	uploadFile(t, h, token, id, "x", "old")
	file := map[string]any{"id": "f", "mimeType": "application/octet-stream", "size": 3}
	args := map[string]any{"id": id, "path": "x", "overwrite": true, "file": file}
	send := func(state string) map[string]any {
		t.Helper()
		p := map[string]any{"name": testReplaceFile, "arguments": args}
		if state != "" {
			p["requestState"] = state
		}
		msg := fileRPC(t, h, "/mcp", a, "tools/call", true, p)
		if msg["error"] != nil {
			t.Fatal(msg["error"])
		}
		return msg["result"].(map[string]any)
	}
	refused := func() {
		t.Helper()
		if send("")["isError"] != true {
			t.Fatal("expected refusal")
		}
	}
	for _, size := range []any{nil, -1, 0.5, (4 << 20) + 1} {
		file["size"] = size
		refused()
	}
	file["size"] = 3
	args["text"] = "both"
	refused()
	delete(args, "text")
	file["data"] = "YWJj"
	refused()
	delete(file, "data")
	delete(args, "file")
	args["text"] = strings.Repeat("x", (4<<20)+1)
	refused()
	delete(args, "text")
	args["file"] = file
	sum := sha256.Sum256([]byte("new"))
	file["digest"] = map[string]any{"algorithm": "sha-256", "value": base64.RawURLEncoding.EncodeToString(sum[:])}
	put := func(state, data string) int {
		return doJSON(t, h, "PUT", "/mcp/uploads", a, data, "HyperDrop-Upload", state, "Content-Type", "application/octet-stream").Code
	}
	for _, bad := range []string{"ne", "new!", "bad"} {
		state := send("")["requestState"].(string)
		if put(state, bad) != 400 || put(state, "new") < 400 {
			t.Fatal("accepted or reused failed upload")
		}
	}
	first := send("")["requestState"].(string)
	second := send("")["requestState"].(string)
	refused()
	// Stream through a real loopback HTTPS connection without a known Content-Length.
	server := httptest.NewTLSServer(h)
	defer server.Close()
	req, err := http.NewRequest("PUT", server.URL+"/mcp/uploads", strings.NewReader("new"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("HyperDrop-Upload", first)
	req.ContentLength = -1
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || send(first)["structuredContent"] == nil {
		t.Fatal("good digest rejected")
	}
	if put(second, "new") != 204 || send(second)["isError"] != true {
		t.Fatal("target changed during upload")
	}
	file["size"] = 0
	refused()
	delete(file, "digest")
	if send("")["structuredContent"] == nil {
		t.Fatal("empty file needs no PUT")
	}
	share := mustTool(t, h, a, "show_share", `{"id":"`+id+`"}`)
	rec := doReq(t, h, "GET", strings.TrimPrefix(share["download_url"].(string), agentTestBase), token, "")
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatal("empty replacement", rec.Code, rec.Body.Len())
	}
	// A full-size payload goes through the raw channel even when it contains
	// invalid UTF-8. The JSON call only carries the metadata.
	payload := strings.Repeat("\xff\x00\x80\x01", 1<<20)
	file["size"] = len(payload)
	state := send("")["requestState"].(string)
	if put(state, payload) != 204 || send(state)["structuredContent"] == nil {
		t.Fatal("rejected 4 MiB transfer")
	}
	rec = doReq(t, h, "GET", strings.TrimPrefix(share["download_url"].(string), agentTestBase), token, "")
	if rec.Code != 200 || rec.Body.String() != payload {
		t.Fatal("4 MiB payload changed", rec.Code, rec.Body.Len())
	}
}

func TestMCPFileRechecksEdit(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	seedUser(t, db, "alice")
	if err := db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	owner, editor := connectAgent(t, h, "bob"), connectAgent(t, h, "alice")
	id := createShareAs(t, h, token, `{"name":"data"}`)
	uploadFile(t, h, token, id, "raw.bin", "old")
	share := `{"id":"` + id + `"`
	who := `{"kind":"user","id":"alice"}`
	mustTool(t, h, owner, "share_with_people", share+`,"people":[`+who+`],"rights":{"edit":true},"notify":false}`)
	args := map[string]any{"id": id, "path": "raw.bin", "overwrite": true, "file": map[string]any{"id": "a", "mimeType": "application/octet-stream", "size": 3}}
	params := map[string]any{"name": testReplaceFile, "arguments": args}
	send := func() map[string]any {
		return fileRPC(t, h, "/mcp", editor, "tools/call", true, params)["result"].(map[string]any)
	}
	state := send()["requestState"].(string)
	if doJSON(t, h, "PUT", "/mcp/uploads", editor, "new", "HyperDrop-Upload", state, "Content-Type", "application/octet-stream").Code != 204 {
		t.Fatal("PUT failed")
	}
	mustTool(t, h, owner, "change_share_person", share+`,"person":`+who+`,"rights":{"edit":false,"add":true}}`)
	params["requestState"] = state
	if send()["isError"] != true {
		t.Fatal("published after losing Edit")
	}
	delete(params, "requestState")
	if send()["isError"] != true {
		t.Fatal("Add granted replacement")
	}
	got := mustTool(t, h, owner, "show_share", share+"}")
	rec := doReq(t, h, "GET", strings.TrimPrefix(got["download_url"].(string), agentTestBase), token, "")
	if rec.Body.String() != "old" {
		t.Fatal("changed without Edit")
	}
}

func TestMCPFileExpiredAndConcurrentRetries(t *testing.T) {
	var book mcpUploadBook
	call := &mcpCall{h: &handler{}}
	call.caller.tok.ID = "c"
	size := float64(1)
	args := contentArgs{File: &fileInput{ID: "x", Size: &size}}
	fields := map[string]any{"file": map[string]any{"id": "x", "size": size}}
	start := func() string {
		t.Helper()
		result, err := book.begin(call, args, fields, apiFile{})
		if err != nil {
			t.Fatal(err)
		}
		return result.(mcpUploadRequest)["requestState"].(string)
	}
	expired := start()
	book.mu.Lock()
	e := book.entries[expired]
	e.expires = time.Now().Add(-time.Second)
	e.data = []byte("x")
	e.timer.Stop()
	book.mu.Unlock()
	if _, err := book.take(expired, "c", fields); err != errUploadState {
		t.Fatal("accepted expired upload")
	}
	state := start()
	put := func() int {
		req := httptest.NewRequest("PUT", "/mcp/uploads", strings.NewReader("x"))
		req.Header.Set("HyperDrop-Upload", state)
		rec := httptest.NewRecorder()
		book.receive(rec, req, "c")
		return rec.Code
	}
	once := func(operation func() bool) {
		t.Helper()
		results := make(chan bool, 8)
		for range cap(results) {
			go func() { results <- operation() }()
		}
		successes := 0
		for range cap(results) {
			if <-results {
				successes++
			}
		}
		if successes != 1 {
			t.Fatalf("got %d successes", successes)
		}
	}
	once(func() bool { return put() == 204 })
	once(func() bool { _, err := book.take(state, "c", fields); return err == nil })
}
