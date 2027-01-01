package api

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// An edit matches and writes the line endings its file uses, whichever ones
// old_text and new_text came with. A file that mixes them is edited as given.
func TestAnEditFollowsTheFilesLineEndings(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"lines","folder":true}`)
	for _, c := range []struct{ name, file, old, new, want string }{
		{"windows, plain new text", "one\r\ntwo\r\nthree\r\n", "two", "two\n2b", "one\r\ntwo\r\n2b\r\nthree\r\n"},
		{"windows, plain old text", "one\r\ntwo\r\nthree\r\n", "one\ntwo", "1\n2", "1\r\n2\r\nthree\r\n"},
		{"windows, as read", "one\r\ntwo\r\nthree\r\n", "one\r\ntwo", "1\r\n2", "1\r\n2\r\nthree\r\n"},
		{"windows, a line taken out", "one\r\ntwo\r\nthree\r\n", "two\n", "", "one\r\nthree\r\n"},
		{"plain, windows texts", "one\ntwo\nthree\n", "one\r\ntwo", "1\r\n2", "1\n2\nthree\n"},
		{"mixed, as given", "one\r\ntwo\nthree\r\n", "two\nthree", "2\n3", "one\r\n2\n3\r\n"},
		{"one line, as given", "one", "one", "1\r\n2", "1\r\n2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			uploadFile(t, h, token, id, "a.txt", c.file)
			mustTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": id, "path": "a.txt", "old_text": c.old, "new_text": c.new})))
			if got := mustTool(t, h, agent, "read_file", `{"id":"`+id+`","path":"a.txt"}`)["text"]; got != c.want {
				t.Fatalf("the file is %q, want %q", got, c.want)
			}
		})
	}
	uploadFile(t, h, token, id, "a.txt", "one\r\ntwo\r\n")
	out, refused := callTool(t, h, agent, "edit_file", string(toolJSON(map[string]any{"id": id, "path": "a.txt", "old_text": "one\r\ntwo", "new_text": "one\ntwo"})))
	if !refused || !strings.Contains(out["error"].(string), "line endings") {
		t.Fatalf("an edit of the line endings alone: %v", out)
	}
}

// countsOf is the files a search answered with how often each holds the query.
func countsOf(out map[string]any) map[string]float64 {
	counts := map[string]float64{}
	files, _ := out["files"].([]any)
	for _, f := range files {
		row := f.(map[string]any)
		counts[row["path"].(string)] = row["count"].(float64)
	}
	return counts
}

// A search says how often the text is there, not only how many places it
// shows: matches close together are one place, and a file shows few.
func TestASearchCountsEveryMatch(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"counts","folder":true}`)
	uploadFile(t, h, token, id, "close.txt", strings.Repeat("the same phrase\n", 12))
	far := strings.Repeat("x", 1000) + "\n"
	uploadFile(t, h, token, id, "far.txt", strings.Repeat("a Same Phrase here\n"+far, 90))
	uploadFile(t, h, token, id, "none.txt", "nothing\n")
	search := func(args map[string]any) map[string]any {
		args["id"], args["query"] = id, "same phrase"
		return mustTool(t, h, agent, "search_files", string(toolJSON(args)))
	}
	all := search(map[string]any{})
	if got := countsOf(all); len(got) != 2 || got["close.txt"] != 12 || got["far.txt"] != 90 || all["total_matches"] != float64(102) || all["total_is_minimum"] != nil {
		t.Fatalf("counts %v in %v", got, all)
	}
	if none := search(map[string]any{"path": "none.txt"}); none["total_matches"] != float64(0) || len(countsOf(none)) != 0 {
		t.Fatalf("no match: %v", none)
	}
	// Each file is counted once, by the call that starts it, so the totals
	// of a search and its cursors add up.
	one := search(map[string]any{"path": "far.txt", "limit": 40})
	if countsOf(one)["far.txt"] != 90 || one["cursor"] == nil {
		t.Fatalf("one file: %v", one)
	}
	places := len(one["matches"].([]any))
	for next := one["cursor"]; next != nil; {
		more := search(map[string]any{"path": "far.txt", "limit": 40, "cursor": next})
		if more["total_matches"] != nil || len(countsOf(more)) != 0 {
			t.Fatalf("a cursor counted again: %v", more)
		}
		places += len(more["matches"].([]any))
		next = more["cursor"]
	}
	if places != 90 {
		t.Fatalf("%d places, want 90", places)
	}
}

// A count the search's bounds cut short says it is the least there is, and
// counting one file never keeps a search of many from the next one.
func TestACountCutShortSaysSo(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"big","folder":true}`)
	body := strings.Repeat("needle\n"+strings.Repeat("x", 1000)+"\n", 600)
	uploadFile(t, h, token, id, "a.txt", body)
	uploadFile(t, h, token, id, "b.txt", "needle\n")
	was := searchCountBytes
	searchCountBytes = 128 << 10
	t.Cleanup(func() { searchCountBytes = was })
	many := mustTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"needle"}`)
	got := countsOf(many)
	if got["a.txt"] <= searchPerFile || got["a.txt"] >= 600 || got["b.txt"] != 1 || many["total_is_minimum"] != true {
		t.Fatalf("many files: %v", many)
	}
	if one := mustTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"needle","path":"a.txt"}`); countsOf(one)["a.txt"] != 600 || one["total_is_minimum"] != nil {
		t.Fatalf("one file is counted whole: %v", one["files"])
	}
}

// Searches an AI app sends together take turns instead of being refused.
func TestSearchesSentTogetherAllAnswer(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"s","folder":true}`)
	uploadFile(t, h, token, id, "a.txt", strings.Repeat(strings.Repeat("x", 100)+"\n", 20000)+"needle")
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if out, refused := callTool(t, h, agent, "search_files", `{"id":"`+id+`","query":"needle"}`); refused || out["total_matches"] != float64(1) {
				t.Errorf("a search among others: %v", out)
			}
		})
	}
	wg.Wait()
}

func TestTurns(t *testing.T) {
	turns := accountTurns{everyone: make(chan struct{}, 2)}
	gone, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	bob, ok := turns.take(context.Background(), "bob")
	if !ok {
		t.Fatal("a free turn was refused")
	}
	if _, ok := turns.take(gone, "bob"); ok {
		t.Fatal("two of one account at once")
	}
	carol, ok := turns.take(context.Background(), "carol")
	if !ok {
		t.Fatal("another account waited")
	}
	gone2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if _, ok := turns.take(gone2, "dave"); ok {
		t.Fatal("three at once in all")
	}
	next := make(chan bool)
	go func() {
		release, ok := turns.take(context.Background(), "dave")
		if ok {
			release()
		}
		next <- ok
	}()
	bob()
	if !<-next {
		t.Fatal("a turn that came free was not taken")
	}
	carol()
	if len(turns.m) != 0 || len(turns.everyone) != 0 {
		t.Fatalf("%d accounts and %d turns kept", len(turns.m), len(turns.everyone))
	}
}

// The words of a name match in any order, whatever their case, and е finds ё.
func TestAnAIAppFindsAFileByItsWords(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	token := seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	id := createShareAs(t, h, token, `{"name":"docs","folder":true}`)
	for _, path := range []string{"Work/draft 2 of meeting.md", "Отчёт за май.txt", "z meeting draft.md", "other.txt"} {
		uploadFile(t, h, token, id, escapeRel(path), "x")
	}
	for query, want := range map[string][]string{
		"meeting draft": {"z meeting draft.md", "Work/draft 2 of meeting.md"}, // the words as typed come first
		"отчет за":      {"Отчёт за май.txt"},
		"МАЙ отчёт":     {"Отчёт за май.txt"},
		"meeting gone":  nil,
	} {
		var got []string
		for _, s := range mustTool(t, h, agent, "find_file", string(toolJSON(map[string]any{"file_name": query})))["shares"].([]any) {
			for _, f := range s.(map[string]any)["files"].([]any) {
				got = append(got, f.(map[string]any)["path"].(string))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q found %q, want %q", query, got, want)
		}
	}
}

// server_status names every tool, so an AI app holding an older list can
// tell what it lacks and what the person does about it.
func TestServerStatusNamesTheTools(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	out := mustTool(t, h, agent, "server_status", `{}`)
	var got []string
	for _, name := range out["tools"].([]any) {
		got = append(got, name.(string))
	}
	var want []string
	for _, tool := range fileRPC(t, h, "/mcp", agent, "tools/list", false, map[string]any{})["result"].(map[string]any)["tools"].([]any) {
		want = append(want, tool.(map[string]any)["name"].(string))
	}
	slices.Sort(got)
	slices.Sort(want)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
	if s, _ := out["if_a_tool_is_missing"].(string); !strings.Contains(s, "Refresh tools list") {
		t.Fatalf("what to do about a missing tool: %q", s)
	}
}

// What a search counts, by its places and by the rest it only counts, is
// every match once, whatever the encoding, the limit and where chunks end.
func TestACountIsExactInEveryEncoding(t *testing.T) {
	var text strings.Builder
	for i := range 400 {
		text.WriteString(strings.Repeat("мама мыла раму ", i*7%41) + "встреча" + strings.Repeat("встреча ", i%4) + "\r\n")
	}
	want := strings.Count(text.String(), "встреча")
	for _, enc := range []textEncoding{encUTF8, enc1251, encUTF16LE, encUTF16BE} {
		body := text.String()
		if enc.wide() {
			body = "\ufeff" + body
		}
		raw, err := enc.encode(body)
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range []int{1 << 10, 5003, searchChunk} {
			for _, limit := range []int{1, 5, 100, 5000} {
				s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("встреча"), overlap: 7 * utf8.UTFMax, budget: 1 << 30, chunk: chunk}
				_, next, done, err := s.file(bytes.NewReader(raw), "f", searchPlace{line: 1}, limit)
				n := s.count
				if err == nil && !done {
					more, whole := s.rest(bytes.NewReader(raw), "f", next, 1<<30)
					if n += more; !whole {
						t.Fatalf("%s: the end was not reached", enc)
					}
				}
				if err != nil || n != want {
					t.Errorf("%s, %d bytes at a time, %d places: %d matches, want %d (%v)", enc, chunk, limit, n, want, err)
				}
			}
			// A budget that runs out in the middle loses and repeats nothing.
			n, at := 0, searchPlace{line: 1}
			for done := false; !done; {
				s := &textSearch{ctx: context.Background(), re: regexp.MustCompile("встреча"), overlap: 7 * utf8.UTFMax, budget: 3000, chunk: chunk}
				if _, at, done, err = s.file(bytes.NewReader(raw), "f", at, 5000); err != nil {
					t.Fatal(err)
				}
				n += s.count
			}
			if n != want {
				t.Errorf("%s in pieces, %d bytes at a time: %d matches, want %d", enc, chunk, n, want)
			}
		}
	}
}
