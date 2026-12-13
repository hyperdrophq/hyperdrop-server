package links

import "testing"

func TestForOneFileLinksTheFile(t *testing.T) {
	got := For("https://d/", "abc", []string{"s1"})
	if got.View != "https://d/share/abc" || got.Download != "https://d/download/abc/s1" {
		t.Fatalf("%+v", got)
	}
}

func TestForSeveralFilesLinksTheZip(t *testing.T) {
	got := For("https://d/", "abc", []string{"s1", "s2"})
	if got.View != "https://d/share/abc" || got.Download != "https://d/zip/abc" {
		t.Fatalf("%+v", got)
	}
}

func TestForTrimsTheBase(t *testing.T) {
	for _, slugs := range [][]string{{"s1"}, {"s1", "s2"}, nil} {
		if a, b := For("https://d", "abc", slugs), For("https://d/", "abc", slugs); a != b {
			t.Fatalf("%v: %+v without the slash, %+v with it", slugs, a, b)
		}
	}
}

// A share with no files yet links the archive, as a share of several does.
func TestForNoFilesLinksTheZip(t *testing.T) {
	if got := For("https://d/", "abc", nil); got.Download != "https://d/zip/abc" {
		t.Fatalf("%+v", got)
	}
}

// The id is one path segment: anything a segment cannot hold is escaped.
func TestForEscapesTheID(t *testing.T) {
	if got := For("https://d/", "a/b", nil); got.View != "https://d/share/a%2Fb" {
		t.Fatalf("%+v", got)
	}
}
