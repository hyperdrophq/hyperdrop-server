package metadb

import (
	"errors"
	"testing"
)

func TestSourcesFiltersAndSlugsPersist(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "nas", Owner: "alice", Sources: []string{"photos", "docs"}})
	slugs, err := db.AssignSlugs(d.ID, []string{"photos/a.jpg", "docs/b.pdf"})
	if err != nil || len(slugs) != 2 || slugs["photos/a.jpg"] == "" {
		t.Fatalf("assign: %v, %v", slugs, err)
	}
	again, _ := db.AssignSlugs(d.ID, []string{"photos/a.jpg", "photos/c.jpg"})
	if again["photos/a.jpg"] != slugs["photos/a.jpg"] || again["photos/c.jpg"] == "" {
		t.Fatalf("slugs must be stable: %v", again)
	}
	got, err := db.EditFilter(d.ID, []FilterEdit{{Source: "photos", Hide: []string{"private"}}, {Source: "docs", SetFixed: true, Fixed: true, FixedList: []string{"b.pdf", "c.pdf"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Sources[0].Hidden != 1 || !got.Sources[1].Fixed {
		t.Fatalf("source state: %+v", got.Sources)
	}
	f, _ := db.Filters(d.ID)
	if f["photos"].Fixed != nil || len(f["photos"].Hidden) != 1 || f["docs"].Fixed == nil || len(*f["docs"].Fixed) != 2 {
		t.Fatalf("filters: %+v", f)
	}
	got, _ = db.EditFilter(d.ID, []FilterEdit{{Source: "photos", Show: []string{"private"}}, {Source: "docs", SetFixed: true, Fixed: false}})
	f, _ = db.Filters(d.ID)
	if len(f["photos"].Hidden) != 0 || f["docs"].Fixed != nil {
		t.Fatalf("undo: %+v", f)
	}
	if _, err := db.EditFilter(d.ID, []FilterEdit{{Source: "music", Hide: []string{"x"}}}); !errors.Is(err, ErrNotASource) {
		t.Fatalf("not a source: %v", err)
	}
	big := make([]string, MaxFilterPaths+1)
	for i := range big {
		big[i] = "p" + string(rune('0'+i%10)) + "/" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26))
	}
	if _, err := db.EditFilter(d.ID, []FilterEdit{{Source: "photos", Hide: big}}); !errors.Is(err, ErrLinkedFilterTooBig) {
		t.Fatalf("cap: %v", err)
	}
	got, err = db.SetSources(d.ID, []string{"docs", "music"})
	if err != nil || len(got.Sources) != 2 || got.Sources[0].Path != "docs" || got.Sources[1].Path != "music" {
		t.Fatalf("set sources: %+v, %v", got.Sources, err)
	}
	f, _ = db.Filters(d.ID)
	if _, stillThere := f["photos"]; stillThere {
		t.Fatal("a removed source's filter must go")
	}
	if s, _ := db.AssignSlugs(d.ID, []string{"docs/b.pdf"}); s["docs/b.pdf"] != slugs["docs/b.pdf"] {
		t.Fatal("slugs of remaining sources survive a source edit")
	}
}
