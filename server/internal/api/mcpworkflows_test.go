package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

func TestAnAIAppManagesFilesAndExpiry(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	call := func(t *testing.T, name, args string) map[string]any { t.Helper(); return mustTool(t, h, a, name, args) }
	page := call(t, "share_text", `{"name":"Page","html":true,"text":"<p>old</p>"}`)
	id := page["id"].(string)
	args := `{"id":"` + id + `"`
	t.Run("page", func(t *testing.T) {
		out := call(t, "edit_page", args+`,"overwrite":true,"html":"<p>new</p>"}`)
		if out["download_url"] != page["download_url"] || out["file"] != page["file"] {
			t.Fatal(out)
		}
		rec := doReq(t, h, "GET", strings.TrimPrefix(page["download_url"].(string), agentTestBase), token, "")
		if rec.Body.String() != "<p>new</p>" {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})
	t.Run("links", func(t *testing.T) {
		files := call(t, "show_share", args+"}")["files"].([]any)
		slug, _ := files[0].(map[string]any)["slug"].(string)
		if slug == "" {
			t.Fatal(files)
		}
		params := `{"share_id":"` + id + `","slugs":["` + slug + `"]`
		linked := call(t, "file_link", params+"}")["links"].([]any)[0].(map[string]any)
		for _, u := range []any{page["view_url"], linked["view_url"], linked["download_url"]} {
			got := call(t, "find_file", `{"file_name":"`+u.(string)+`"}`)
			if rows := got["shares"].([]any); len(rows) != 1 || rows[0].(map[string]any)["share_id"] != id {
				t.Fatal(u, got)
			}
		}
		call(t, "file_link", params+`,"stop":true}`)
	})
	t.Run("folders", func(t *testing.T) {
		folder := args + `,"path":"folder"}`
		call(t, "make_folder", folder)
		call(t, "remove_folder", folder)
	})
	t.Run("schedule", func(t *testing.T) {
		got := call(t, "edit_share", args+`,"expires":"2d","apply_in":"1h"}`)
		if got["pending"] == nil || got["expires_at"] != nil {
			t.Fatal(got)
		}
		if got := call(t, "edit_share", args+`,"cancel":"expiry"}`); got["pending"] != nil {
			t.Fatal(got)
		}
	})
	t.Run("batch", func(t *testing.T) {
		other := call(t, "share_text", `{"name":"Other","text":"old"}`)
		if _, refused := callTool(t, h, a, "edit_page", `{"id":"`+other["id"].(string)+`","overwrite":true,"html":"<p>no</p>"}`); !refused {
			t.Fatal("edited a note as HTML")
		}
		ids := `{"ids":["` + other["id"].(string) + `","missing"]`
		got := call(t, "edit_shares", ids+`,"pin":true,"links_enabled":false}`)
		if len(got["failed"].([]any)) != 1 || got["updated"].([]any)[0].(map[string]any)["links_enabled"] != false {
			t.Fatal(got)
		}
		got = call(t, "delete_shares", ids+"}")
		if len(got["failed"].([]any)) != 1 || len(got["deleted"].([]any)) != 1 {
			t.Fatal(got)
		}
	})
}

func TestAnAIAppManagesPeople(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	seedUser(t, db, "alice")
	if err := db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	a := connectAgent(t, h, "bob")
	alice := connectAgent(t, h, "alice")
	admin, err := db.User(metadb.DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	var device string
	for _, tok := range admin.Tokens {
		if tok.Kind == "" {
			device = tok.ID
		}
	}
	now := time.Now()
	_, chief, _, _, err := db.MintAgentConnectionApprovedBy(admin.Username, device, "AI app · Claude (claude.ai)", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ConfirmAgentConnection(chief, now); err != nil {
		t.Fatal(err)
	}

	call := func(t *testing.T, name, args string) map[string]any { t.Helper(); return mustTool(t, h, a, name, args) }
	find := call(t, "find_people", `{"query":"ali"}`)
	if !strings.Contains(string(toolJSON(find)), `"alice"`) {
		t.Fatal(find)
	}
	for _, invalid := range []string{
		`[{"kind":"user","name":"ali"}]`,
		`[{"kind":"user","name":"alice","id":"alice"}]`,
		`[{"kind":"user","id":"alice"},{"kind":"user","name":"alice"}]`,
		`[{"kind":"user","id":"bob"}]`,
		`[{"kind":"user","id":"alice","level":"owner"}]`,
	} {
		if _, refused := callTool(t, h, a, "share_text", `{"name":"Should fail","text":"no","with":`+invalid+"}"); !refused {
			t.Fatal(invalid)
		}
	}
	if got := call(t, "list_shares", "{}"); got["total"] != float64(0) {
		t.Fatal("created before resolving recipients", got)
	}
	note := call(t, "share_text", `{"name":"List","text":"one","links_enabled":false,"with":[{"kind":"user","name":"alice","level":"edit"}],"notify":false}`)
	args := `{"id":"` + note["id"].(string) + `"`
	mustTool(t, h, alice, "edit_text", args+`,"overwrite":true,"text":"two"}`)
	show := call(t, "show_share_people", args+"}")
	if show["owner"] != "bob" || len(show["shared_with"].([]any)) != 1 {
		t.Fatal(show)
	}
	seedUser(t, db, "alice2")
	if _, refused := callTool(t, h, a, "share_with_people", args+`,"people":[{"kind":"user","name":"alice"}]}`); !refused {
		t.Fatal("accepted ambiguous name")
	}
	if _, refused := callTool(t, h, alice, "share_with_people", args+`,"people":[{"kind":"user","id":"alice2"}]}`); !refused {
		t.Fatal("Edit gave sharing rights")
	}
	who := `{"kind":"user","id":"alice"}`
	call(t, "change_share_person", args+`,"person":`+who+`,"rights":{"edit":false}}`)
	if _, refused := callTool(t, h, alice, "edit_text", args+`,"overwrite":true,"text":"three"}`); !refused {
		t.Fatal("still editable")
	}
	call(t, "unshare_with_people", args+`,"people":[`+who+`]}`)
	if _, refused := callTool(t, h, alice, "read_text", args+"}"); !refused {
		t.Fatal("still readable")
	}
	call(t, "share_with_people", args+`,"people":[`+who+`],"rights":{"edit":true},"notify":false}`)
	mustTool(t, h, alice, "edit_text", args+`,"overwrite":true,"text":"four"}`)
	owner := args + `,"username":"alice"}`
	for _, other := range []string{chief, alice} {
		if _, refused := callTool(t, h, other, "change_share_owner", owner); !refused {
			t.Fatal("non-owner transferred share")
		}
	}
	if out := call(t, "change_share_owner", owner); out["owner"] != "alice" {
		t.Fatal(out)
	}
}

func TestAnAIAppUpdatesLinkedFolders(t *testing.T) {
	h, db := linkedTestAPIUsers(t)
	seedUser(t, db, "bob")
	seedUser(t, db, "alice")
	if err := db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	roots := []string{"photo", "public-share"}
	if _, err := db.UpdateUser("bob", metadb.Settings{SourceRoots: &roots}); err != nil {
		t.Fatal(err)
	}
	a := connectAgent(t, h, "bob")
	share := mustTool(t, h, a, "share_server_folder", `{"server_path":"photo/2024","with":[{"id":"alice","kind":"user"}],"notify":false}`)
	if share["people"] == nil {
		t.Fatal(share)
	}
	args := `{"id":"` + share["id"].(string) + `"`
	path := args + `,"server_path":"photo/2024"`
	if _, refused := callTool(t, h, a, "add_server_folders", args+`,"server_paths":["outside/denied"]}`); !refused {
		t.Fatal("bypassed allowed roots")
	}
	if _, refused := callTool(t, h, a, "edit_server_folder", path+`,"remove":true}`); !refused {
		t.Fatal("emptied share")
	}
	for _, op := range []string{`"fixed":true`, `"hide":["a.jpg"]`, `"show":["a.jpg"]`, `"live":true`} {
		got := mustTool(t, h, a, "edit_server_folder", path+","+op+"}")
		if strings.HasPrefix(op, `"hide"`) && got["file_count"] != float64(1) {
			t.Fatal(got)
		}
	}
	got := mustTool(t, h, a, "add_server_folders", args+`,"fixed_paths":["public-share"]}`)
	if len(got["server_folders"].([]any)) != 2 {
		t.Fatal(got)
	}
	got = mustTool(t, h, a, "edit_server_folder", path+`,"remove":true}`)
	if raw, _ := json.Marshal(got["server_folders"]); string(raw) != `["public-share"]` {
		t.Fatal(got)
	}
}

func TestMCPWorkflowAnnotations(t *testing.T) {
	hints := map[string]mcpTool{}
	for _, tool := range mcpTools {
		hints[tool.name] = tool
	}
	for _, name := range []string{"find_people", "show_share_people", "read_text", "find_file"} {
		if !hints[name].readOnly || hints[name].destructive {
			t.Errorf("expected read-only tool %s", name)
		}
	}
	for _, name := range []string{"replace_file_content", "edit_page", "edit_text", "edit_share", "edit_shares", "delete_shares", "change_share_owner", "unshare_with_people", "change_share_person", "share_with_people", "edit_server_folder", "remove_folder", "file_link"} {
		if hints[name].readOnly || !hints[name].destructive {
			t.Errorf("expected destructive annotation on %s", name)
		}
	}
}

func TestAnAIAppRevisesOnlyTheEntryPage(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	bob := seedUser(t, db, "bob")
	a := connectAgent(t, h, "bob")
	id := createShareAs(t, h, bob, `{"name":"site","folder":true,"files":[{"path":"index.html","size":3},{"path":"extra.html","size":4}]}`)
	uploadFile(t, h, bob, id, "index.html", "old")
	uploadFile(t, h, bob, id, "extra.html", "keep")
	args := `{"id":"` + id + `"`
	edit := args + `,"overwrite":true,"html":"new"}`
	if _, refused := callTool(t, h, a, "edit_page", edit); !refused {
		t.Fatal("picked an arbitrary page")
	}
	mustTool(t, h, a, "edit_share", args+`,"entry":"index.html"}`)
	before := mustTool(t, h, a, "show_share", args+"}")
	edited := mustTool(t, h, a, "edit_page", edit)
	if edited["entry"] != "index.html" || edited["opens"] != "page" || edited["download_kind"] != "zip" || edited["playback_verified"] != false {
		t.Fatal(edited)
	}
	after := mustTool(t, h, a, "show_share", args+"}")
	if after["entry"] != "index.html" || after["file_count"] != float64(2) {
		t.Fatal(after)
	}
	for _, file := range before["files"].([]any) {
		f := file.(map[string]any)
		want := "keep"
		if f["path"] == "index.html" {
			want = "new"
		}
		rec := doReq(t, h, "GET", "/download/"+id+"/"+f["slug"].(string), bob, "")
		if rec.Body.String() != want {
			t.Fatalf("file %v = %d %q", f, rec.Code, rec.Body.String())
		}
	}
}

func TestMCPServerFolderMatchesPublicView(t *testing.T) {
	h, db := linkedTestAPIUsers(t)
	seedUser(t, db, "bob")
	roots := []string{"photo", "public-share"}
	if _, err := db.UpdateUser("bob", metadb.Settings{SourceRoots: &roots}); err != nil {
		t.Fatal(err)
	}
	a := connectAgent(t, h, "bob")
	for _, tc := range []struct {
		name, args, opens, kind, redirect string
		missing                           bool
	}{
		{"missing with two files", `{"server_path":"photo/2024","entry":"index.html"}`, "listing", "zip", "", true},
		{"missing with one file", `{"server_path":"photo/2024/a.jpg","entry":"index.html"}`, "file", "file", "/view/", true},
		{"site", `{"server_path":"public-share","entry":"index.html"}`, "page", "file", "/site/", false},
		{"gallery", `{"server_path":"photo/2024","media":true}`, "gallery", "zip", "", false},
		{"direct", `{"server_path":"photo/2024/a.jpg"}`, "file", "file", "/view/", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := mustTool(t, h, a, "share_server_folder", tc.args)
			id := out["id"].(string)
			rec := doReq(t, h, "GET", "/share/"+id, "", "")
			if tc.redirect == "" && rec.Code != 200 || tc.redirect != "" && (rec.Code != 302 || !strings.Contains(rec.Header().Get("Location"), tc.redirect)) {
				t.Fatalf("view returned %d %q", rec.Code, rec.Header().Get("Location"))
			}
			if strings.Contains(rec.Body.String(), `id="lb"`) != (tc.opens == "gallery") {
				t.Fatal("public gallery disagrees with the requested presentation")
			}
			shown := mustTool(t, h, a, "show_share", `{"id":"`+id+`","path_prefix":"other"}`)
			for _, r := range []map[string]any{out, shown} {
				if r["opens"] != tc.opens || r["download_kind"] != tc.kind || r["playback_verified"] != false {
					t.Errorf("presentation = %v", r)
				}
				adv, _ := r["advisories"].([]any)
				if slices.Contains(adv, any("entry_missing")) != tc.missing || tc.missing && (r["entry"] != "index.html" || r["view_note"] == nil || len(adv) != 1) {
					t.Errorf("advice = %v", r)
				}
			}
		})
	}
}
