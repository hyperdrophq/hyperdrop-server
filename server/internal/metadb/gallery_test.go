package metadb

import "testing"

func TestGalleryMergesBySlugAndFollowsTheFile(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "pics", Owner: "alice", Media: true})
	a := commit(t, db, d.ID, "a.jpg", 1)
	b := commit(t, db, d.ID, "b.mp4", 1)
	taken := at
	if err := db.SetGallery(d.ID, map[string]GalleryItem{a.Slug: {Width: 10, Height: 20, TakenAt: &taken}, "not-a-slug": {Width: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetGallery(d.ID, map[string]GalleryItem{b.Slug: {DurationMS: 3000}}); err != nil {
		t.Fatal(err)
	}
	g, err := db.Gallery(d.ID)
	if err != nil || len(g) != 2 || g[a.Slug].Width != 10 || !g[a.Slug].TakenAt.Equal(at) || g[b.Slug].DurationMS != 3000 {
		t.Fatalf("gallery: %+v, %v", g, err)
	}
	if _, err := db.RemoveFiles(d.ID, []string{"a.jpg"}); err != nil {
		t.Fatal(err)
	}
	if g, _ = db.Gallery(d.ID); len(g) != 1 {
		t.Fatalf("gallery row must go with its file: %+v", g)
	}
}
