package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// callTool calls one tool over a legacy revision and answers its
// structured result and whether the tool refused.
func callTool(t *testing.T, h http.Handler, agent, name, args string) (map[string]any, bool) {
	t.Helper()
	rec := doJSON(t, h, "POST", "/mcp", agent,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`,
		"MCP-Protocol-Version", "2025-06-18")
	if rec.Code != 200 {
		t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
	}
	var out struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			Structured map[string]any `json:"structuredContent"`
			IsError    bool           `json:"isError"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	unmarshal(t, rec, &out)
	if out.Error != nil {
		t.Fatalf("%s: protocol error %s", name, out.Error.Message)
	}
	if out.Result.IsError {
		return map[string]any{"error": out.Result.Content[0].Text}, true
	}
	return out.Result.Structured, false
}

func mustTool(t *testing.T, h http.Handler, agent, name, args string) map[string]any {
	t.Helper()
	out, refused := callTool(t, h, agent, name, args)
	if refused {
		t.Fatalf("%s refused: %v", name, out["error"])
	}
	return out
}

func TestEveryToolIsDescribedForAnAIApp(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	rec := doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var out struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Title       string         `json:"title"`
				Description string         `json:"description"`
				Schema      map[string]any `json:"inputSchema"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	unmarshal(t, rec, &out)
	if len(out.Result.Tools) != len(mcpTools) || len(mcpTools) == 0 {
		t.Fatalf("listed %d of %d tools: %s", len(out.Result.Tools), len(mcpTools), rec.Body)
	}
	seen := map[string]bool{}
	for _, tool := range out.Result.Tools {
		if seen[tool.Name] {
			t.Errorf("%s is listed twice", tool.Name)
		}
		seen[tool.Name] = true
		if tool.Title == "" || tool.Description == "" || tool.Schema["type"] != "object" {
			t.Errorf("%s lacks a title, a description or a schema", tool.Name)
		}
		if _, ok := tool.Annotations["readOnlyHint"].(bool); !ok {
			t.Errorf("%s does not say whether it only reads", tool.Name)
		}
		// No tool takes or answers a secret: there is no window to ask the person in.
		props, _ := tool.Schema["properties"].(map[string]any)
		for arg := range props {
			for _, secret := range []string{"password", "totp", "code", "token", "secret"} {
				if strings.Contains(arg, secret) && arg != "remove_password" {
					t.Errorf("%s takes %q", tool.Name, arg)
				}
			}
		}
	}
}

// Every route a tool may call exists, and none is an administrator's.
func TestEveryAgentRouteIsRegisteredAndNoAdminRoute(t *testing.T) {
	gates := map[string]string{}
	for _, reg := range muxRegistrations(t) {
		gates[reg.Method+" "+reg.Pattern] = reg.Gate
	}
	for pattern := range agentRoutes {
		gate, ok := gates[pattern]
		switch {
		case !ok:
			t.Errorf("agentRoutes names %q, which api.go does not register", pattern)
		case gate != "auth" && gate != "read":
			t.Errorf("agentRoutes names %q behind the %q gate: a tool calls an account's own routes only", pattern, gate)
		}
	}
}

func TestAnAIAppSharesANoteAndManagesIt(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")

	status := mustTool(t, h, agent, "server_status", `{}`)
	if status["username"] != "bob" || status["role"] != "user" {
		t.Fatalf("status %v", status)
	}

	note := mustTool(t, h, agent, "share_text", `{"text":"milk, eggs","name":"Shopping List!","expires":"2d"}`)
	id, _ := note["id"].(string)
	if id == "" || note["file"] != "shopping-list.txt" || note["text"] != true || note["expires_at"] == nil ||
		note["view_url"] != agentTestBase+"/share/"+id || !strings.HasPrefix(note["download_url"].(string), agentTestBase+"/download/"+id+"/") {
		t.Fatalf("note %v", note)
	}
	if got := mustTool(t, h, agent, "read_text", `{"id":"`+id+`"}`); got["text"] != "milk, eggs" {
		t.Fatalf("read %v", got)
	}

	listed := mustTool(t, h, agent, "list_shares", `{"name_filter":"shopping"}`)
	if rows, _ := listed["shares"].([]any); len(rows) != 1 || listed["total"] != float64(1) {
		t.Fatalf("list %v", listed)
	}
	found := mustTool(t, h, agent, "find_file", `{"file_name":"SHOPPING"}`)
	if rows, _ := found["shares"].([]any); len(rows) != 1 || found["searched"] != float64(1) {
		t.Fatalf("find %v", found)
	}

	edited := mustTool(t, h, agent, "edit_share", `{"id":"`+id+`","name":"Groceries","remove_expires":true,"pin":true,"links_enabled":false}`)
	if edited["name"] != "Groceries" || edited["expires_at"] != nil || edited["pinned"] != true || edited["links_enabled"] != false {
		t.Fatalf("edited %v", edited)
	}
	// A note opens as itself: the server's refusal reaches the model in its own words.
	if out, refused := callTool(t, h, agent, "edit_share", `{"id":"`+id+`","files":true}`); !refused || !strings.Contains(out["error"].(string), "text-share") {
		t.Fatalf("a note became a listing: %v", out)
	}
	// An argument no tool has is refused, not dropped.
	if out, refused := callTool(t, h, agent, "edit_share", `{"id":"`+id+`","password":"hunter2hunter2"}`); !refused || !strings.Contains(out["error"].(string), "password") {
		t.Fatalf("a password argument: %v", out)
	}

	shown := mustTool(t, h, agent, "show_share", `{"id":"`+id+`"}`)
	files, _ := shown["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["path"] != "shopping-list.txt" {
		t.Fatalf("show %v", shown)
	}
	link := mustTool(t, h, agent, "file_link", `{"share_id":"`+id+`","paths":["shopping-list.txt"]}`)
	links, _ := link["links"].([]any)
	if len(links) != 1 || !strings.HasPrefix(links[0].(map[string]any)["view_url"].(string), agentTestBase+"/f/") {
		t.Fatalf("file link %v", link)
	}

	if out := mustTool(t, h, agent, "delete_share", `{"id":"`+id+`"}`); out["deleted"] != id {
		t.Fatalf("delete %v", out)
	}
	if _, refused := callTool(t, h, agent, "show_share", `{"id":"`+id+`"}`); !refused {
		t.Fatal("a deleted share is still shown")
	}

	other := mustTool(t, h, agent, "share_text", `{"text":"x","name":"Other"}`)
	copied := mustTool(t, h, agent, "duplicate_share", `{"id":"`+other["id"].(string)+`","name":"Other 2"}`)
	if copied["name"] != "Other 2" || copied["id"] == other["id"] {
		t.Fatalf("copy %v", copied)
	}
	// The copy fills in the background; the test ends when it has.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if row := mustTool(t, h, agent, "show_share", `{"id":"`+copied["id"].(string)+`"}`); row["copying"] == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the copy never finished")
		}
	}
}

func TestAnAIAppPublishesAPageAndEditsFiles(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	bob := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")

	page := mustTool(t, h, agent, "share_text", `{"text":"<!doctype html><h1>Hi</h1>","name":"Trip plan","html":true}`)
	if page["file"] != "trip-plan.html" || page["text"] != nil || page["opens"] != "file" {
		t.Fatalf("page %v", page)
	}

	rec := doReq(t, h, "POST", "/api/shares", bob, `{"name":"docs","folder":true,"files":[{"path":"a.txt","size":5},{"path":"b.txt","size":5}]}`)
	var docs shareResp
	unmarshal(t, rec, &docs)
	uploadFile(t, h, bob, docs.ID, "a.txt", "hello")
	uploadFile(t, h, bob, docs.ID, "b.txt", "world")

	moved := mustTool(t, h, agent, "move_file", `{"id":"`+docs.ID+`","from":"a.txt","to":"sub/c.txt"}`)
	if moved["file_count"] != float64(2) {
		t.Fatalf("move %v", moved)
	}
	shown := mustTool(t, h, agent, "show_share", `{"id":"`+docs.ID+`","path_prefix":"sub"}`)
	if files, _ := shown["files"].([]any); len(files) != 1 || shown["matched_files"] != float64(1) {
		t.Fatalf("show under a prefix %v", shown)
	}
	gone := mustTool(t, h, agent, "delete_file", `{"id":"`+docs.ID+`","path":"sub/c.txt"}`)
	if gone["file_count"] != float64(1) {
		t.Fatalf("delete file %v", gone)
	}
	if out, refused := callTool(t, h, agent, "edit_share", `{"id":"`+docs.ID+`","files":true,"media":true}`); !refused {
		t.Fatalf("two answers to what the link opens: %v", out)
	}
	if listing := mustTool(t, h, agent, "edit_share", `{"id":"`+docs.ID+`","files":true}`); listing["opens"] != "listing" {
		t.Fatalf("listing %v", listing)
	}
}

func TestAnAIAppMakesAndEditsAReceiveInbox(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")

	inbox := mustTool(t, h, agent, "create_inbox", `{"name":"Photos from the trip","note":"Drop them here","max_files":20}`)
	id, _ := inbox["id"].(string)
	if inbox["upload_url"] != agentTestBase+"/receive/"+id || inbox["receive_inbox"] != true || inbox["view_url"] != nil || inbox["max_files"] != float64(20) {
		t.Fatalf("inbox %v", inbox)
	}
	listed := mustTool(t, h, agent, "list_inboxes", `{}`)
	if rows, _ := listed["inboxes"].([]any); len(rows) != 1 {
		t.Fatalf("inboxes %v", listed)
	}
	if shares := mustTool(t, h, agent, "list_shares", `{}`); len(shares["shares"].([]any)) != 0 {
		t.Fatalf("an inbox is listed as a share: %v", shares)
	}
	closed := mustTool(t, h, agent, "edit_inbox", `{"id":"`+id+`","close":true,"note":""}`)
	if closed["closed"] != true || closed["note"] != nil {
		t.Fatalf("closed %v", closed)
	}
	if out, refused := callTool(t, h, agent, "edit_share", `{"id":"`+id+`","pin":true}`); !refused {
		t.Fatalf("an inbox was pinned: %v", out)
	}
	note := mustTool(t, h, agent, "share_text", `{"text":"x","name":"n"}`)
	if out, refused := callTool(t, h, agent, "edit_inbox", `{"id":"`+note["id"].(string)+`","close":true}`); !refused {
		t.Fatalf("a share was closed as an inbox: %v", out)
	}
}

func TestAnAIAppSeesOnlyItsOwnAccount(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"the admin's"}`)
	var theirs shareResp
	unmarshal(t, rec, &theirs)
	for _, call := range [][2]string{
		{"show_share", `{"id":"` + theirs.ID + `"}`},
		{"delete_share", `{"id":"` + theirs.ID + `"}`},
		{"edit_share", `{"id":"` + theirs.ID + `","pin":true}`},
		{"read_text", `{"id":"` + theirs.ID + `"}`},
	} {
		if out, refused := callTool(t, h, agent, call[0], call[1]); !refused {
			t.Errorf("%s reached another account's share: %v", call[0], out)
		}
	}
	// A share id is one path segment, whatever a model sends.
	if out, refused := callTool(t, h, agent, "show_share", `{"id":"../users"}`); !refused {
		t.Errorf("a path in an id: %v", out)
	}
	if rec := doReq(t, h, "GET", "/api/shares/"+theirs.ID, testToken, ""); rec.Code != 200 {
		t.Fatalf("the share is gone: %d", rec.Code)
	}
}

func TestMCPNoIconFromUntrustedHost(t *testing.T) {
	c := mcpCall{h: &handler{}, r: httptest.NewRequest("POST", "https://untrusted.invalid/mcp/key", nil)}
	if _, ok := c.serverInfo()["icons"]; ok {
		t.Error("server without a configured identity advertised a remote icon")
	}
}

func checkMCPServerIcon(t *testing.T, raw any) {
	t.Helper()
	info, _ := raw.(map[string]any)
	want := []any{map[string]any{
		"src": agentTestBase + "/apple-touch-icon.png", "mimeType": "image/png", "sizes": []any{"512x512"},
	}}
	if info["name"] != "hyperdrop" || info["title"] != "HyperDrop" || !reflect.DeepEqual(info["icons"], want) {
		t.Errorf("expected the HyperDrop PNG on the canonical server origin, got %v", info)
	}
}

func TestMCPSpeaksEveryRevisionItNames(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")

	// The first revision: a batch, with a notification that answers nothing.
	rec := doJSON(t, h, "POST", "/mcp", agent, `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":"b","method":"nope"}]`)
	var batch []map[string]any
	unmarshal(t, rec, &batch)
	if rec.Code != 200 || len(batch) != 2 || batch[1]["error"] == nil {
		t.Fatalf("batch: %d %s", rec.Code, rec.Body)
	}
	if rec = doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); rec.Code != 202 || rec.Body.Len() != 0 {
		t.Fatalf("a notification: %d %s", rec.Code, rec.Body)
	}
	// A revision this server does not speak is answered with one it does.
	rec = doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`)
	if !strings.Contains(rec.Body.String(), `"protocolVersion":"`+mcpLatestLegacy+`"`) {
		t.Fatalf("initialize: %s", rec.Body)
	}
	var init struct {
		Result struct{ ServerInfo map[string]any }
	}
	unmarshal(t, rec, &init)
	checkMCPServerIcon(t, init.Result.ServerInfo)
	if rec = doJSON(t, h, "POST", "/mcp", agent, `{not json`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "-32700") {
		t.Fatalf("bad JSON: %d %s", rec.Code, rec.Body)
	}
	if rec = doReq(t, h, "GET", "/mcp", agent, ""); rec.Code != 405 {
		t.Fatalf("GET: %d", rec.Code)
	}

	// The stateless revision: headers that repeat the body, and no initialize.
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpModern + `","io.modelcontextprotocol/clientCapabilities":{}}`
	modern := func(method, name, params string) (int, map[string]any) {
		headers := []string{"MCP-Protocol-Version", mcpModern, "Mcp-Method", method}
		if name != "" {
			headers = append(headers, "Mcp-Name", name)
		}
		rec := doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{`+params+`}}`, headers...)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := modern("server/discover", "", meta)
	result, _ := out["result"].(map[string]any)
	if code != 200 || result["resultType"] != "complete" || result["supportedVersions"] == nil {
		t.Fatalf("discover: %d %v", code, out)
	}
	discovery, _ := result["_meta"].(map[string]any)
	checkMCPServerIcon(t, discovery["io.modelcontextprotocol/serverInfo"])
	code, out = modern("tools/list", "", meta)
	if result, _ = out["result"].(map[string]any); code != 200 || result["ttlMs"] == nil || result["resultType"] != "complete" {
		t.Fatalf("tools/list: %d %v", code, out)
	}
	code, out = modern("tools/call", "server_status", `"name":"server_status","arguments":{},`+meta)
	if result, _ = out["result"].(map[string]any); code != 200 || result["structuredContent"] == nil {
		t.Fatalf("tools/call: %d %v", code, out)
	}
	if code, out = modern("tools/call", "list_shares", `"name":"server_status","arguments":{},`+meta); code != 400 || out["error"] == nil {
		t.Fatalf("a tool name the header contradicts: %d %v", code, out)
	}
	if code, out = modern("tools/list", "", ""); code != 400 {
		t.Fatalf("no _meta: %d %v", code, out)
	}
	if code, out = modern("initialize", "", meta); code != 404 {
		t.Fatalf("initialize on the stateless revision: %d %v", code, out)
	}
	rec = doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "MCP-Protocol-Version", "2031-01-01")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"supported"`) {
		t.Fatalf("an unknown revision: %d %s", rec.Code, rec.Body)
	}
}

func TestAnAIAppEditsANoteWithoutChangingItsLinks(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	note := mustTool(t, h, agent, "share_text", `{"name":"Shopping","text":"milk","links_enabled":false,"expires":"2d"}`)
	id := note["id"].(string)
	for _, text := range []string{"eggs", "rice", "  café\n"} {
		args, _ := json.Marshal(map[string]any{"id": id, "text": text, "overwrite": true})
		got := mustTool(t, h, agent, "edit_text", string(args))
		for _, k := range []string{"id", "file", "view_url", "download_url", "links_enabled", "expires_at"} {
			if got[k] != note[k] {
				t.Fatalf("changed %s: %v -> %v", k, note, got)
			}
		}
		if read := mustTool(t, h, agent, "read_text", `{"id":"`+id+`"}`); read["text"] != text {
			t.Fatal(read)
		}
	}
	page := mustTool(t, h, agent, "share_text", `{"name":"Site","text":"<p>page</p>","html":true}`)
	for _, args := range []string{`{"id":"` + id + `","overwrite":true,"text":" "}`, `{"id":"` + id + `","overwrite":true,"text":"` + strings.Repeat("x", 262145) + `"}`, `{"id":"` + page["id"].(string) + `","overwrite":true,"text":"oops"}`} {
		if out, refused := callTool(t, h, agent, "edit_text", args); !refused {
			t.Fatalf("accepted: %v", out)
		}
	}
}

func TestAnAIAppFindsAndEditsANoteSharedWithItOnlyWithEdit(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	seedUser(t, db, "alice")
	if err := db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	owner := connectAgent(t, h, "bob")
	reader := connectAgent(t, h, "alice")
	grant := func(id string, rights metadb.Rights) {
		t.Helper()
		if added, updated, result, err := db.PutGrants(id, []metadb.GrantInput{grantTo("alice", rights)}, metadb.GrantOpts{By: "bob"}); err != nil || len(added)+len(updated) != 1 {
			t.Fatalf("grant: %v, %v", result, err)
		}
	}
	note := mustTool(t, h, owner, "share_text", `{"name":"First","text":"old"}`)
	id := note["id"].(string)
	grant(id, metadb.Rights{Add: true})
	args := `{"id":"` + id + `","overwrite":true,"text":"new"}`
	if _, refused := callTool(t, h, reader, "edit_text", args); !refused {
		t.Fatal("Add replaced a note")
	}
	if got := mustTool(t, h, reader, "read_text", `{"id":"`+id+`"}`); got["text"] != "old" {
		t.Fatal(got)
	}
	grant(id, metadb.Rights{Edit: true})
	mustTool(t, h, reader, "edit_text", args)
	if got := mustTool(t, h, owner, "read_text", `{"id":"`+id+`"}`); got["text"] != "new" {
		t.Fatal(got)
	}
	// Put the original note beyond the first page of grants. Each way of
	// finding it must follow the cursor before applying the result limit.
	for range 100 {
		newer, err := db.CreateShare(metadb.CreateOptions{Name: "Newer", Owner: "bob"})
		if err != nil {
			t.Fatal(err)
		}
		grant(newer.ID, metadb.Rights{})
	}
	for _, filter := range []string{`"offset":100`, `"name_filter":"first"`, `"name_filter":"` + note["view_url"].(string) + `"`} {
		got := mustTool(t, h, reader, "list_shares", `{"shared_with_me":true,"limit":1,`+filter+`}`)
		rows, _ := got["shared_with_me"].([]any)
		if len(rows) != 1 || rows[0].(map[string]any)["id"] != id || got["truncated"] != false {
			t.Errorf("filter %s: %v", filter, got)
		}
	}
}

func TestMCPSharingGuidance(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	for _, part := range []string{"Quick Look", "playback", "download_url"} {
		if !strings.Contains(mcpInstructions, part) {
			t.Errorf("missing %s", part)
		}
	}
	for _, tool := range mcpTools {
		if tool.name == "share_server_folder" && (!strings.Contains(tool.description, "unsupported") || !strings.Contains(tool.description, "files:true")) {
			t.Errorf("missing gallery restriction in %s", tool.description)
		}
		switch tool.name {
		case "share_text", "edit_page", "share_server_folder":
			if !strings.Contains(tool.description, "Quick Look") || strings.Contains(tool.description, "share_files") {
				t.Errorf("%s guidance: %s", tool.name, tool.description)
			}
		}
	}
	page := mustTool(t, h, a, "share_text", `{"name":"Clips","text":"<script>document.body.textContent='clips'</script>","html":true}`)
	edit := mustTool(t, h, a, "edit_page", `{"id":"`+page["id"].(string)+`","overwrite":true,"html":"<p>Clips</p>"}`)
	for _, out := range []map[string]any{page, edit} {
		viewNote, _ := out["view_note"].(string)
		if !strings.Contains(viewNote, "Quick Look") {
			t.Fatal(out)
		}
		adv, _ := out["advisories"].([]any)
		if out["opens"] != "file" || out["entry"] != nil || out["download_kind"] != "file" || out["playback_verified"] != false ||
			!slices.Equal(adv, []any{"browser_required", "quick_look_html_limited"}) {
			t.Fatal(out)
		}
	}
	note := mustTool(t, h, a, "share_text", `{"name":"Note","text":"ordinary note"}`)
	if note["view_note"] != nil || note["advisories"] != nil || note["download_kind"] != "file" {
		t.Fatal(note)
	}
}
