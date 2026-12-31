package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"hyperdrop/server/internal/metadb"
)

// Parts read one after another are the file, whatever it holds and wherever
// a limit falls, and none of them cuts a character.
func TestFilePartsJoinIntoTheFile(t *testing.T) {
	for _, text := range []string{"", "a", "привет, как дела?\nхорошо\n", strings.Repeat("🙂", 40),
		strings.Repeat("no line end here ", 30), "\ufeffname,price\r\nчай,2\r\n", "\n\n\n"} {
		for limit := contentMinBytes; limit < 40; limit++ {
			var got strings.Builder
			for offset, n := int64(0), 0; ; n++ {
				var p filePart
				if err := p.readPart(strings.NewReader(text), int64(len(text)), offset, limit); err != nil {
					t.Fatal(err)
				}
				if p.Binary || p.Lossy || !utf8.ValidString(p.Text) || (offset > 0 && p.Offset != offset) || n > len(text) {
					t.Fatalf("%q at %d by %d = %+v", text, offset, limit, p)
				}
				got.WriteString(p.Text)
				if p.Next == 0 {
					break
				}
				offset = p.Next
			}
			if got.String() != strings.TrimPrefix(text, "\ufeff") {
				t.Fatalf("by %d: %q, want %q", limit, got.String(), text)
			}
		}
	}
}

func TestFilePartFromAnyOffset(t *testing.T) {
	text := "первая\nвторая\n"
	for offset := int64(-40); offset < 40; offset++ {
		var p filePart
		if err := p.readPart(strings.NewReader(text), int64(len(text)), offset, 64); err != nil {
			t.Fatal(err)
		}
		if p.Binary || p.Lossy || p.Next != 0 || !strings.HasSuffix(text, p.Text) || text[p.Offset:] != p.Text {
			t.Fatalf("at %d = %+v", offset, p)
		}
	}
	for name, b := range map[string]string{"nul": "ab\x00cd", "bytes": "\xfa\xfe\x01\xfc", "koi8": "\xf0\xd2\xc9\xd7\xc5\xd4 \xcd\xc9\xd2", "western": "\xe9 \xe8 \xfc"} {
		var p filePart
		if _ = p.readPart(strings.NewReader(b), int64(len(b)), 0, 64); !p.Binary || p.Text != "" {
			t.Errorf("%s = %+v", name, p)
		}
	}
	bad := strings.Repeat("log line ", 9) + "\xff"
	var p filePart
	if _ = p.readPart(strings.NewReader(bad), int64(len(bad)), 0, 512); p.Binary || !p.Lossy || !strings.HasSuffix(p.Text, "\uFFFD") {
		t.Errorf("one bad byte = %+v", p)
	}
}

// A search finds a match wherever the chunks fall, at its place and line.
func TestSearchFindsMatchesAcrossChunks(t *testing.T) {
	const word = "Встреча"
	for pad := 0; pad < 700; pad += 3 {
		text := strings.Repeat("ж", pad) + "\n" + word + strings.Repeat(" z", 900) + "\nвстреча"
		s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("(?i)встреча"), overlap: 7 * utf8.UTFMax,
			budget: 1 << 20, chunk: 512}
		found, _, done, err := s.file(strings.NewReader(text), "f", searchPlace{line: 1}, 10)
		if err != nil || !done || len(found) != 2 {
			t.Fatalf("pad %d: %v %v %v", pad, found, done, err)
		}
		if found[0].Offset != int64(strings.Index(text, word)) || found[0].Line != 2 ||
			found[1].Offset != int64(strings.LastIndex(text, "встреча")) || found[1].Line != 3 ||
			!strings.Contains(found[0].Text, word) || !utf8.ValidString(found[0].Text) {
			t.Fatalf("pad %d: %+v", pad, found)
		}
	}
}

// A search out of budget answers a place to go on from, and going on finds
// every match once.
func TestSearchGoesOnFromItsCursor(t *testing.T) {
	defer func(n int64) { searchMaxBytes = n }(searchMaxBytes)
	searchMaxBytes = 1 // one chunk a call
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"chats","folder":true}`)
	filler := strings.Repeat("nothing to see on this line\n", 4000)
	for i := range 3 {
		uploadFile(t, h, token, id, fmt.Sprintf("chat%d.txt", i), filler+"needle\n"+strings.Repeat(filler, 3)+"needle\n")
	}
	seen, cursor := map[string]int{}, ""
	for calls := 0; ; calls++ {
		out := mustTool(t, h, agent, "search_files", string(toolJSON(map[string]any{"id": id, "query": "needle", "cursor": cursor})))
		for _, m := range out["matches"].([]any) {
			row := m.(map[string]any)
			seen[fmt.Sprint(row["path"], ":", row["line"])]++
		}
		if out["cursor"] == nil {
			break
		}
		if cursor = out["cursor"].(string); calls > 60 {
			t.Fatal("the search never ended", cursor)
		}
	}
	if len(seen) != 6 || seen["chat0.txt:4001"] != 1 || seen["chat2.txt:16002"] != 1 {
		t.Fatalf("found %v", seen)
	}
}

func TestAnAIAppPeeksSearchesAndReads(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"mix","folder":true}`)
	chat := strings.Repeat("[10:01] Мама: ты где?\n", 400)
	uploadFile(t, h, token, id, escapeRel("Chats/Skype/мама #1.txt"), chat+"[10:05] Мама: купи ХЛЕБ\n")
	uploadFile(t, h, token, id, "src/main.go", "package main\n\nfunc main() {}\n")
	uploadFile(t, h, token, id, "photo.jpg", string(aJPEG(t, 8, 6)))

	peek := mustTool(t, h, agent, "peek_files", `{"id":"`+id+`","limit":2}`)
	rows := peek["files"].([]any)
	first, second := rows[0].(map[string]any), rows[1].(map[string]any)
	if len(rows) != 2 || !strings.HasPrefix(first["text"].(string), "[10:01] Мама") || len(first["text"].(string)) > peekDefaultBytes ||
		first["next_offset"] == nil || second["binary"] != true || peek["next_after"] != "photo.jpg" || peek["remaining"] != float64(1) {
		t.Fatalf("peek %v", peek)
	}
	if first["sha256"] != sha(chat+"[10:05] Мама: купи ХЛЕБ\n") || second["sha256"] != sha(string(aJPEG(t, 8, 6))) {
		t.Fatalf("the versions %v and %v", first["sha256"], second["sha256"])
	}
	rest := mustTool(t, h, agent, "peek_files", `{"id":"`+id+`","after":"photo.jpg"}`)
	if rows := rest["files"].([]any); len(rows) != 1 || rows[0].(map[string]any)["text"] != "package main\n\nfunc main() {}\n" || rest["next_after"] != nil {
		t.Fatalf("the rest %v", rest)
	}
	named := mustTool(t, h, agent, "peek_files", `{"id":"`+id+`","paths":["src/main.go","gone.txt"]}`)
	if rows := named["files"].([]any); rows[0].(map[string]any)["text"] == nil || rows[1].(map[string]any)["error"] == nil {
		t.Fatalf("named %v", named)
	}

	found := mustTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"хлеб"}`)
	places := found["matches"].([]any)
	if len(places) != 1 || found["files_searched"] != float64(2) || found["files_skipped"] != float64(1) || found["cursor"] != nil {
		t.Fatalf("search %v", found)
	}
	place := places[0].(map[string]any)
	if place["path"] != "Chats/Skype/мама #1.txt" || place["line"] != float64(401) || !strings.Contains(place["text"].(string), "купи ХЛЕБ") {
		t.Fatalf("place %v", place)
	}
	if none := mustTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"хлеб","match_case":true}`); len(none["matches"].([]any)) != 0 {
		t.Fatalf("case %v", none)
	}
	many := mustTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"ты где"}`)
	if len(many["matches"].([]any)) != searchPerFile || len(many["more_in"].([]any)) != 1 {
		t.Fatalf("many %v", many)
	}
	if one := mustTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"ты где","path":"Chats/Skype/мама #1.txt","limit":9}`); len(one["matches"].([]any)) != 9 || one["cursor"] == nil {
		t.Fatalf("one file %v", one)
	}

	part := mustTool(t, h, agent, "read_file", string(toolJSON(map[string]any{"id": id, "path": place["path"], "offset": place["offset"]})))
	if part["text"] != "ХЛЕБ\n" || part["next_offset"] != nil {
		t.Fatalf("read %v", part)
	}
	tail := mustTool(t, h, agent, "read_file", string(toolJSON(map[string]any{"id": id, "path": place["path"], "offset": -20})))
	if !strings.HasSuffix(tail["text"].(string), "ХЛЕБ\n") {
		t.Fatalf("tail %v", tail)
	}
	if out, refused := callTool(t, h, agent, "read_file", `{"id":"`+id+`","path":"photo.jpg"}`); !refused || !strings.Contains(out["error"].(string), "image/jpeg") {
		t.Fatalf("a picture %v", out)
	}
	for _, path := range []string{"", "../a", "Chats", "gone.txt"} {
		if _, refused := callTool(t, h, agent, "read_file", `{"id":"`+id+`","path":"`+path+`"}`); !refused {
			t.Errorf("read %q", path)
		}
	}
	// Another account's AI app reads and searches nothing here.
	seedUser(t, db, "carol")
	other := connectAgent(t, h, "carol")
	for tool, args := range map[string]string{"read_file": `"path":"src/main.go"`, "search_files": `"query":"main"`, "peek_files": `"limit":1`,
		"edit_file": `"path":"src/main.go","old_text":"main","new_text":"x"`} {
		if out, refused := callTool(t, h, other, tool, `{"id":"`+id+`",`+args+`}`); !refused {
			t.Errorf("%s answered a stranger %v", tool, out)
		}
	}
}

func TestAnAIAppEditsPartOfAFile(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"docs","folder":true}`)
	// Longer than one part, with characters across every boundary.
	body := strings.Repeat("строка & <tag>\r\n", 60000)
	uploadFile(t, h, token, id, "a.txt", "one\n"+body+"цена: 10\n")
	uploadFile(t, h, token, id, "b.txt", "keep")
	link := mustTool(t, h, agent, "file_link", `{"share_id":"`+id+`","paths":["a.txt"]}`)["links"].([]any)[0].(map[string]any)["download_url"].(string)
	edit := func(old, new string, all bool) (map[string]any, bool) {
		return callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": id, "path": "a.txt", "old_text": old, "new_text": new, "replace_all": all})))
	}
	read := func() string {
		return doReq(t, h, "GET", strings.TrimPrefix(link, agentTestBase), token, "").Body.String()
	}
	if out, refused := edit("цена: 10", "цена: 12", false); refused || out["replacements"] != float64(1) || out["path"] != "a.txt" {
		t.Fatalf("edit %v", out)
	}
	if read() != "one\n"+body+"цена: 12\n" {
		t.Fatal("the edit changed something else, or the link is gone")
	}
	for name, try := range map[string][2]string{"absent": {"цена: 99", "x"}, "twice": {"строка", "x"}, "empty": {"", "x"}, "same": {"one", "one"}} {
		if out, refused := edit(try[0], try[1], false); !refused {
			t.Errorf("%s: %v", name, out)
		}
	}
	if out, refused := edit("строка & ", "", true); refused || out["replacements"] != float64(60000) {
		t.Fatalf("all %v", out)
	}
	if got := read(); strings.Contains(got, "строка") || !strings.HasSuffix(got, "цена: 12\n") {
		t.Fatal("replace_all")
	}
	uploadFile(t, h, token, id, "bad.txt", strings.Repeat("fine text ", 20)+"\xff")
	if out, refused := callTool(t, h, agent, "edit_file", `{"id":"`+id+`","path":"bad.txt","old_text":"text","new_text":"x","replace_all":true}`); !refused || !strings.Contains(out["error"].(string), "damage") {
		t.Fatalf("a file that is not UTF-8 throughout: %v", out)
	}
}

func TestSearchRefusesWhatItCannotRun(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	id := createShareAs(t, h, token, `{"name":"s"}`)
	uploadFile(t, h, token, id, "a.txt", "a.c abc")
	search := func(body string) (int, string) {
		rec := doJSON(t, h, "POST", "/api/shares/"+id+"/search", token, body)
		return rec.Code, rec.Body.String()
	}
	for _, body := range []string{`{}`, `{"query":"  "}`, `{"query":"` + strings.Repeat("x", 201) + `"}`, `{"query":"x","cursor":"nonsense"}`,
		`{"query":"x","cursor":"1:0:%zz"}`, `{"query":"x","regex":true}`} {
		if code, answer := search(body); code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", body, code, answer)
		}
	}
	// The query is literal text, never a pattern.
	if code, answer := search(`{"query":"a.c"}`); code != 200 || strings.Count(answer, `"offset"`) != 1 {
		t.Errorf("literal = %d %s", code, answer)
	}
	var b searchBook
	if !b.begin("bob") || b.begin("bob") || !b.begin("carol") || b.begin("dave") {
		t.Error("one search an account, two in all")
	}
	if b.end("bob"); !b.begin("dave") {
		t.Error("an ended search still counts")
	}
}

// Text in every encoding reads, joins, searches and edits as the same text,
// at the file's own offsets, and an edit leaves the file in its encoding.
func TestOtherEncodingsReadSearchAndEdit(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"old","folder":true}`)
	text := strings.Repeat("Мама (10:01): ты где?\r\n", 9000) + "Ёжик: купи Хлеб\r\nпока\r\n"
	for _, enc := range []textEncoding{encUTF8, enc1251, encUTF16LE, encUTF16BE} {
		want := text
		if enc.wide() {
			want = "\ufeff" + strings.ReplaceAll(text, "Ёжик", "Ёжик 🙂")
		}
		raw, err := enc.encode(want)
		if err != nil {
			t.Fatal(err)
		}
		name := string(enc) + ".txt"
		uploadFile(t, h, token, id, name, string(raw))
		call := func(tool string, args map[string]any) map[string]any {
			args["id"] = id
			return mustTool(t, h, agent, tool, string(toolJSON(args)))
		}
		var got strings.Builder
		for offset := 0.0; ; {
			p := call("read_file", map[string]any{"path": name, "offset": offset, "limit": 70001})
			if p["encoding"] != string(enc) || (offset > 0 && p["offset"] != offset) || p["unreadable_bytes_replaced"] != nil {
				t.Fatalf("%s at %v: %v %v", enc, offset, p["encoding"], p["offset"])
			}
			got.WriteString(p["text"].(string))
			if p["next_offset"] == nil {
				break
			}
			offset = p["next_offset"].(float64)
		}
		if got.String() != strings.TrimPrefix(want, "\ufeff") {
			t.Fatalf("%s: the parts are not the file", enc)
		}
		found := call("search_files", map[string]any{"query": "хлеб", "path": name})["matches"].([]any)
		if len(found) != 1 || found[0].(map[string]any)["line"] != float64(9001) {
			t.Fatalf("%s: found %v", enc, found)
		}
		if p := call("read_file", map[string]any{"path": name, "offset": found[0].(map[string]any)["offset"]}); p["text"] != "Хлеб\r\nпока\r\n" {
			t.Fatalf("%s: at the match %v", enc, p["text"])
		}
		call("edit_file", map[string]any{"path": name, "old_text": "Хлеб", "new_text": "Чай"})
		link := mustTool(t, h, agent, "file_link", string(toolJSON(map[string]any{"share_id": id, "paths": []string{name}})))
		url := link["links"].([]any)[0].(map[string]any)["download_url"].(string)
		edited, _ := enc.encode(strings.ReplaceAll(want, "Хлеб", "Чай"))
		if doReq(t, h, "GET", strings.TrimPrefix(url, agentTestBase), token, "").Body.String() != string(edited) {
			t.Fatalf("%s: the edit did not keep the encoding", enc)
		}
	}
	if out, refused := callTool(t, h, agent, "edit_file", `{"id":"`+id+`","path":"windows-1251.txt","old_text":"Чай","new_text":"🙂"}`); !refused || !strings.Contains(out["error"].(string), "encoding") {
		t.Fatalf("a character Windows-1251 lacks: %v", out)
	}
}

// Whatever the encoding and the limit, parts join into the file.
func TestPartsJoinInEveryEncoding(t *testing.T) {
	for _, enc := range []textEncoding{enc1251, encUTF16LE, encUTF16BE} {
		want := "привет, как дела\nхорошо, а у тебя\n" + strings.Repeat("нормально ", 9)
		if enc.wide() {
			want = "\ufeff" + strings.Repeat("🙂a", 20) + want
		}
		raw, _ := enc.encode(want)
		for limit := contentMinBytes; limit < 50; limit++ {
			got := ""
			for offset := int64(0); ; {
				var p filePart
				if err := p.readPart(bytes.NewReader(raw), int64(len(raw)), offset, limit); err != nil {
					t.Fatal(err)
				}
				if p.Encoding != enc || p.Lossy || (offset > 0 && p.Offset != offset) {
					t.Fatalf("%s by %d at %d: %+v", enc, limit, offset, p)
				}
				got += p.Text
				if p.Next == 0 {
					break
				}
				offset = p.Next
			}
			if got != strings.TrimPrefix(want, "\ufeff") {
				t.Fatalf("%s by %d: %q", enc, limit, got)
			}
		}
	}
}

// searchAll searches text with a buffer of size bytes, limit places a call,
// going on until the end.
func searchAll(t *testing.T, raw []byte, query string, size, limit int) []textMatch {
	t.Helper()
	var all []textMatch
	at := searchPlace{line: 1}
	for calls := 0; ; calls++ {
		s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("(?i)" + regexp.QuoteMeta(query)),
			overlap: utf8.RuneCountInString(query) * utf8.UTFMax, budget: 1, chunk: size}
		found, next, done, err := s.file(bytes.NewReader(raw), "f", at, limit)
		if err != nil && err != errNotText {
			t.Fatal(err)
		}
		all = append(all, found...)
		if done {
			return all
		}
		if calls > len(raw)+10 {
			t.Fatalf("the search does not move past %+v", next)
		}
		at = next
	}
}

// Every place a search answers, resumed after every chunk, is where the
// words are in the file, and every occurrence is inside one of them.
func TestSearchAnswersEveryPlaceInEveryEncoding(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	pieces := []string{"хлеб", "Хлеб", "а", " ", "\n", "ы ", "слово "}
	for i := range 400 {
		enc := []textEncoding{encUTF8, enc1251, encUTF16LE, encUTF16BE}[i%4]
		var b strings.Builder
		b.WriteString("просто текст ")
		for range r.Intn(900) {
			b.WriteString(pieces[r.Intn(len(pieces))])
			if enc != enc1251 && r.Intn(9) == 0 {
				b.WriteString("🙂")
			}
		}
		text, mark := b.String(), ""
		if enc.wide() {
			mark = "\ufeff"
		}
		raw, err := enc.encode(mark + text)
		if err != nil {
			t.Fatal(err)
		}
		places := searchAll(t, raw, "хлеб", 500+r.Intn(900), 1+r.Intn(4))
		word := int64(0)
		inside := func(at int64) bool {
			for _, p := range places {
				tail, _ := enc.decode(raw[p.Offset:])
				if !strings.EqualFold(string(tail[:len("хлеб")]), "хлеб") {
					t.Fatalf("%s: place %d is not the word", enc, p.Offset)
				}
				if before, _ := enc.decode(raw[:p.Offset]); p.Line != 1+strings.Count(string(before), "\n") {
					t.Fatalf("%s: line %d at %d", enc, p.Line, p.Offset)
				}
				if at >= p.Offset && at <= p.Offset+2*searchContext {
					return true
				}
			}
			return false
		}
		for from := 0; ; {
			k := strings.Index(strings.ToLower(text[from:]), "хлеб")
			if k < 0 {
				break
			}
			from += k
			if word = enc.fileLen([]byte(mark + text[:from])); !inside(word) {
				t.Fatalf("%s: the word at %d is in no place answered", enc, word)
			}
			from += len("хлеб")
		}
		for k := 1; k < len(places); k++ {
			if places[k].Offset <= places[k-1].Offset {
				t.Fatalf("%s: places out of order or repeated", enc)
			}
		}
	}
}

func TestSearchFindsAMatchAnExcerptCuts(t *testing.T) {
	text := "needle" + strings.Repeat("x", 157) + "needle and more" + strings.Repeat("y", 400)
	s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("needle"), overlap: 24, budget: 1 << 20, chunk: searchChunk}
	if found, _, _, _ := s.file(strings.NewReader(text), "f", searchPlace{line: 1}, 10); len(found) != 2 {
		t.Fatalf("found %+v", found)
	}
}

// A file that turns to another encoding, or to bytes, after a long start is
// searched as its parts are read.
func TestSearchJudgesEveryPartOfAFile(t *testing.T) {
	start := strings.Repeat("plain ascii log line\n", 20000)
	late, _ := enc1251.encode(strings.Repeat("купи хлеб завтра\n", 3))
	found := searchAll(t, append([]byte(start), late...), "хлеб", searchChunk, 100)
	if len(found) != 1 || found[0].Line != 20001 || !strings.Contains(found[0].Text, "купи хлеб завтра") || found[0].Offset != int64(len(start)+5) {
		t.Fatalf("a late Windows-1251 part: %+v", found)
	}
	tail := []byte("needle\n" + start + "\x00\x01needle" + strings.Repeat("\x00\x9f", 50000) + "\n" + start + "last needle\n")
	if found = searchAll(t, tail, "needle", searchChunk, 100); len(found) != 2 || found[0].Offset != 0 ||
		found[1].Offset != int64(len(tail)-7) || found[1].Line != 1+bytes.Count(tail[:len(tail)-7], []byte{'\n'}) {
		t.Fatalf("bytes in the middle: %+v", found)
	}
	mixed := append([]byte(start), bytes.Repeat(late, 400)...)
	mixed = append(mixed, start+"слово\n"...)
	if found = searchAll(t, mixed, "слово", searchChunk, 100); len(found) != 1 || found[0].Offset != int64(len(mixed)-11) {
		t.Fatalf("UTF-8 after Windows-1251: %+v", found)
	}
	s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("слово"), overlap: 20, budget: 1 << 30, chunk: searchChunk}
	if _, _, _, err := s.file(bytes.NewReader(mixed), "f", searchPlace{line: 1}, 10); err != nil || !s.partial {
		t.Fatalf("a file of two encodings counts as wholly searched: %v", err)
	}
	// A match across the turn, wherever the chunks end.
	for pad := range 900 {
		raw := append([]byte(strings.Repeat("x", sniffBytes+pad)+" error "), bytes.Repeat(late, 60)...)
		if found = searchAll(t, raw, "error купи", 700, 100); len(found) != 1 || found[0].Offset != int64(sniffBytes+pad+1) {
			t.Fatalf("across the turn, %d further: %+v", pad, found)
		}
	}
}

func TestSearchChargesWhatItOnlyLooksAt(t *testing.T) {
	left := int64(1 << 20)
	s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("x"), overlap: 4, budget: left, chunk: 512}
	if _, _, _, err := s.file(bytes.NewReader(make([]byte, sniffBytes)), "f", searchPlace{line: 1}, 1); err != errNotText || s.budget != left-int64(sniffBytes) {
		t.Fatalf("%v, %d left", err, s.budget)
	}
}

// Edits of one file at once all land, or say they did not.
func TestParallelEditsLoseNothing(t *testing.T) {
	h, db, b := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"mix","folder":true}`)
	filler := strings.Repeat("filler line\n", 20000)
	for round := range 8 {
		uploadFile(t, h, token, id, "a.txt", "alpha\n"+filler+"omega\n"+filler+"gamma\n")
		words := []string{"alpha", "omega", "gamma"}
		var wg sync.WaitGroup
		refused := make([]bool, len(words))
		for k, word := range words {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(k*round) * time.Millisecond)
				_, refused[k] = callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{
					"id": id, "path": "a.txt", "old_text": word, "new_text": strings.ToUpper(word)})))
			}()
		}
		wg.Wait()
		for k, word := range words {
			out := mustTool(t, h, agent, "search_files", string(toolJSON(map[string]any{"id": id, "query": strings.ToUpper(word), "match_case": true})))
			if landed := len(out["matches"].([]any)) == 1; landed == refused[k] {
				t.Fatalf("round %d: %s refused %v, landed %v", round, word, refused[k], landed)
			}
		}
	}
	if n := b.FS.OpenPublishes("bob"); n != 0 {
		t.Fatalf("%d publishes stay open", n)
	}
}

func TestAnEditNeverMakesAFileItCannotRead(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"e","folder":true}`)
	wide, _ := encUTF16LE.encode("\ufeffпервая строка")
	cyrillic, _ := enc1251.encode("привет всем")
	uploadFile(t, h, token, id, "wide.txt", string(wide))
	uploadFile(t, h, token, id, "old.txt", string(cyrillic))
	uploadFile(t, h, token, id, "aaa.txt", "aaa")
	edit := func(path, old, new string) (map[string]any, bool) {
		return callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": id, "path": path, "old_text": old, "new_text": new})))
	}
	read := func(path string) any {
		return mustTool(t, h, agent, "read_file", `{"id":"`+id+`","path":"`+path+`"}`)["text"]
	}
	if read("wide.txt") != "первая строка" {
		t.Fatal("the byte order mark is in the text")
	}
	if out, refused := edit("wide.txt", "первая строка", "вторая"); refused || read("wide.txt") != "вторая" {
		t.Fatalf("utf-16 %v", out)
	}
	if out, refused := edit("old.txt", "привет всем", "ПРИВЕТ ВСЕМ"); !refused || read("old.txt") != "привет всем" {
		t.Fatalf("a text no longer told apart: %v", out)
	}
	if out, refused := edit("aaa.txt", "aa", "b"); !refused || !strings.Contains(out["error"].(string), "more than once") {
		t.Fatalf("overlapping places: %v", out)
	}
	if out, refused := edit("aaa.txt", "aaa", ""); refused || out["size"] != float64(0) || read("aaa.txt") != "" {
		t.Fatalf("emptied %v", out)
	}
	note := mustTool(t, h, agent, "share_text", `{"name":"N","text":"hello"}`)
	if out, refused := callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": note["id"], "path": note["file"], "old_text": "hello", "new_text": "x"}))); !refused || !strings.Contains(out["error"].(string), "edit_text") {
		t.Fatalf("a note %v", out)
	}
}

// A share whose whole record is past what a tool reads is still looked
// through and edited.
func TestManyFilesArePeekedAndEdited(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"big","folder":true}`)
	for start := 0; start < 16000; start += 4000 {
		commits := make([]metadb.CommitInput, 4000)
		for i := range commits {
			commits[i] = metadb.CommitInput{ShareID: id, Path: fmt.Sprintf("many/%s-%05d.txt", strings.Repeat("long", 30), start+i),
				SHA256: strings.Repeat("a", 64), Mime: "text/plain", UploadSession: "seeded"}
		}
		if _, _, err := db.CommitUploads(commits); err != nil {
			t.Fatal(err)
		}
	}
	uploadFile(t, h, token, id, "a.txt", "hello there")
	if _, refused := callTool(t, h, agent, "show_share", `{"id":"`+id+`"}`); !refused {
		t.Fatal("the share is not past the limit, so this proves nothing")
	}
	peek := mustTool(t, h, agent, "peek_files", `{"id":"`+id+`","limit":1}`)
	if rows := peek["files"].([]any); len(rows) != 1 || rows[0].(map[string]any)["text"] != "hello there" || peek["remaining"] != float64(16000) {
		t.Fatalf("peek %v", peek)
	}
	if out := mustTool(t, h, agent, "edit_file", `{"id":"`+id+`","path":"a.txt","old_text":"there","new_text":"you"}`); out["replacements"] != float64(1) {
		t.Fatalf("edit %v", out)
	}
	if out := mustTool(t, h, agent, "read_file", `{"id":"`+id+`","path":"a.txt"}`); out["text"] != "hello you" {
		t.Fatalf("read %v", out)
	}
}

// A linked entry keeps its disk's spelling, and every tool takes that
// spelling back.
func TestLinkedNamesInTheirDisksSpelling(t *testing.T) {
	h, back, vol := linkedTestAPI(t)
	bob := seedUser(t, back.DB, "bob")
	if rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":["public-share"]}`); rec.Code != 200 {
		t.Fatalf("bob's server folders = %d %s", rec.Code, rec.Body)
	}
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, bob, `{"name":"Linked","source":"public-share"}`)
	const folder = "cafe\u0301"
	dir := filepath.Join(vol, "public-share")
	if err := os.Mkdir(filepath.Join(dir, folder), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cafes.txt", folder + ".txt", "cafz.txt", folder + "/re\u0301sume\u0301.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("needle "+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	call := func(tool string, args map[string]any) map[string]any {
		args["id"] = id
		return mustTool(t, h, agent, tool, string(toolJSON(args)))
	}
	found := call("search_files", map[string]any{"query": "needle"})["matches"].([]any)
	if len(found) != 4 {
		t.Fatalf("found %v", found)
	}
	for _, m := range found {
		path := m.(map[string]any)["path"]
		if one := call("search_files", map[string]any{"query": "needle", "path": path})["matches"].([]any); len(one) != 1 {
			t.Errorf("search of %q found %v", path, one)
		}
		if p := call("read_file", map[string]any{"path": path}); !strings.HasPrefix(p["text"].(string), "needle") {
			t.Errorf("read of %q = %v", path, p)
		}
	}
	if in := call("search_files", map[string]any{"query": "needle", "path_prefix": folder})["matches"].([]any); len(in) != 1 {
		t.Errorf("in the folder %v", in)
	}
	seen, after := 0, ""
	for range 10 {
		peek := call("peek_files", map[string]any{"limit": 1, "after": after})
		seen += len(peek["files"].([]any))
		if peek["next_after"] == nil {
			break
		}
		after = peek["next_after"].(string)
	}
	if seen != 5 {
		t.Errorf("peeked at %d files one at a time, want 5", seen)
	}
	if out, refused := callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": id, "path": "cafes.txt", "old_text": "needle", "new_text": "x"}))); !refused || !strings.Contains(out["error"].(string), "folder on the server") {
		t.Errorf("a server folder's file was edited: %v", out)
	}
}

// Edits sent together take turns, whatever files they are in.
func TestManyEditsAtOnceAllLand(t *testing.T) {
	h, db, b := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"p","folder":true}`)
	const edits = 14
	for i := range edits {
		uploadFile(t, h, token, id, fmt.Sprintf("f%d.txt", i%3), "w00 w01 w02 w03 w04 w05 w06 w07 w08 w09 w10 w11 w12 w13")
	}
	var wg sync.WaitGroup
	for i := range edits {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, refused := callTool(t, h, agent, "edit_file", fmt.Sprintf(`{"id":"%s","path":"f%d.txt","old_text":"w%02d","new_text":"DONE"}`, id, i%3, i)); refused {
				t.Errorf("edit %d: %v", i, out)
			}
		}()
	}
	wg.Wait()
	done := 0
	for i := range 3 {
		done += strings.Count(mustTool(t, h, agent, "read_file", fmt.Sprintf(`{"id":"%s","path":"f%d.txt"}`, id, i))["text"].(string), "DONE")
	}
	if done != edits || b.FS.OpenPublishes("bob") != 0 {
		t.Fatalf("%d of %d landed, %d publishes open", done, edits, b.FS.OpenPublishes("bob"))
	}
}

func TestEditSlots(t *testing.T) {
	var e editSlots
	release, ok := e.take(context.Background(), "bob")
	if !ok {
		t.Fatal("a free slot was refused")
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := e.take(gone, "bob"); ok {
		t.Fatal("two edits of one account at once")
	}
	other, ok := e.take(context.Background(), "alice")
	if !ok {
		t.Fatal("another account waited")
	}
	other()
	release()
	if len(e.m) != 0 {
		t.Fatalf("%d slots kept", len(e.m))
	}
}

// An edit costs the difference, as a plain overwrite does.
func TestAnEditNeedsNoRoomForTheWholeFile(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	quota := int64(4 << 20)
	if _, _, err := db.CreateUser("bob", "bob-pw", metadb.RoleUser, metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	token, err := db.MintToken("bob", "test")
	if err != nil {
		t.Fatal(err)
	}
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"q","folder":true}`)
	uploadFile(t, h, token, id, "a.txt", strings.Repeat("filler line\n", 200000)+"alpha\n")
	mustTool(t, h, agent, "edit_file", `{"id":"`+id+`","path":"a.txt","old_text":"alpha","new_text":"ALPHA"}`)
	uploadFile(t, h, token, id, "b.txt", strings.Repeat("x", 1700000))
	if out, refused := callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": id, "path": "a.txt", "old_text": "ALPHA", "new_text": strings.Repeat("y", 300000)}))); !refused {
		t.Fatalf("an edit past the quota landed: %v", out)
	}
}

// Bytes that mean nothing right after a byte order mark are not dropped.
func TestAnEditRefusesStrayBytesAfterTheMark(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"m","folder":true}`)
	for name, raw := range map[string]string{
		"u8.txt":  "\xef\xbb\xbf\x80\x81hello world, some words",
		"u16.txt": "\xff\xfe\x01\xdch\x00e\x00l\x00l\x00o\x00",
	} {
		uploadFile(t, h, token, id, name, raw)
		var p filePart
		if err := p.readPart(strings.NewReader(raw), int64(len(raw)), 0, 1000); err != nil || !p.Lossy {
			t.Errorf("%s: %+v %v", name, p, err)
		}
		if out, refused := callTool(t, h, agent, "edit_file", `{"id":"`+id+`","path":"`+name+`","old_text":"hello","new_text":"HELLO"}`); !refused {
			t.Errorf("%s was edited: %v", name, out)
		}
	}
}

// A cursor carries a name JSON cannot, as an old disk spells it.
func TestCursorsCarryAnyName(t *testing.T) {
	for _, path := range []string{"a b/100%.txt", "p\xff.txt", "caf\xe9/\xed.txt", "привет.txt", "\uFFFD.txt"} {
		var carried string
		if err := json.Unmarshal(toolJSON(searchCursor(path, searchPlace{offset: 9, line: 2})), &carried); err != nil {
			t.Fatal(err)
		}
		if got, at, ok := parseSearchCursor(carried); !ok || got != path || at != (searchPlace{offset: 9, line: 2}) {
			t.Errorf("%q came back as %q %v %v", path, got, at, ok)
		}
	}
	h, db, b := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"n","folder":true}`)
	for _, name := range []string{"a.txt", "p1.txt", "q%.txt", "z.txt"} {
		uploadFile(t, h, token, id, escapeRel(name), "words")
	}
	if _, err := groupsRaw(t, b.FS.DataDir()).Exec("UPDATE files SET path = CAST(X'70FF2E747874' AS TEXT) WHERE path = 'p1.txt'"); err != nil {
		t.Fatal(err)
	}
	after := ""
	for page := 0; ; page++ {
		out := mustTool(t, h, agent, "peek_files", string(toolJSON(map[string]any{"id": id, "limit": 1, "after": after})))
		if out["next_after"] == nil {
			if page != 3 {
				t.Fatalf("%d pages, want 4", page+1)
			}
			break
		}
		if after = out["next_after"].(string); page > 3 {
			t.Fatalf("stuck at %q", after)
		}
	}
}

func FuzzFilePart(f *testing.F) {
	f.Add([]byte("привет\nhi"), int64(3), int64(16))
	f.Add([]byte("\xff\xfeh\x00\x3d\xd8"), int64(1), int64(16))
	f.Add([]byte("\xef\xf0\xe8\xe2\xe5\xf2"), int64(2), int64(16))
	f.Add([]byte("\xff\x00"), int64(-1), int64(16))
	f.Fuzz(func(t *testing.T, b []byte, offset, limit int64) {
		limit = contentMinBytes + (limit & 0xff)
		var p filePart
		if err := p.readPart(bytes.NewReader(b), int64(len(b)), offset, limit); err != nil {
			t.Skip()
		}
		if !utf8.ValidString(p.Text) || p.Offset < 0 || p.Offset > int64(len(b)) || (p.Next != 0 && p.Next <= p.Offset) {
			t.Fatalf("%+v", p)
		}
		s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("(?i)hi"), overlap: 8, budget: 1 << 20, chunk: 512}
		start := time.Now()
		if _, _, _, err := s.file(bytes.NewReader(b), "f", searchPlace{line: 1}, 3); err != nil && err != errNotText {
			t.Fatal(err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("the search does not move")
		}
	})
}
