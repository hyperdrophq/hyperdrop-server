package hevctag

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// trackHeader is a tkhd: its version and flags, the times, the track's id.
func trackHeader(version byte, id uint32, enabled bool) []byte {
	head := []byte{version, 0, 0, 0}
	if enabled {
		head[3] = 1
	}
	times := make([]byte, 8)
	if version == 1 {
		times = make([]byte, 16)
	}
	return testBox("tkhd", head, times, binary.BigEndian.AppendUint32(nil, id), make([]byte, 60))
}

func trackIDs(ids ...uint32) []byte {
	var b []byte
	for _, id := range ids {
		b = binary.BigEndian.AppendUint32(b, id)
	}
	return b
}

// chapterFilm has a picture track naming chapter tracks 8 and 9, and the
// four letters `chap` in the picture data, where they are not a reference.
func chapterFilm(version byte, textOn, pictureOn bool) []byte {
	stbl := testBox("mdia", testBox("minf", testBox("stbl",
		sampleDescription(testBox("avc1", make([]byte, 20))))))
	moov := testBox("moov",
		testBox("trak", trackHeader(version, 1, true),
			testBox("tref", testBox("sync", trackIDs(2)), testBox("chap", trackIDs(8, 9))), stbl),
		testBox("trak", trackHeader(version, 8, textOn), stbl),
		testBox("trak", trackHeader(version, 9, pictureOn), stbl))
	return append(append(testBox("ftyp", []byte("isom")), moov...), testBox("mdat", []byte("..chap..picture.."))...)
}

// Read whole, the film differs from the original only in the reference's own
// type field, which is a box every player skips.
func TestTheReaderHidesTheChapterReferenceAndNothingElse(t *testing.T) {
	for _, version := range []byte{0, 1} {
		file := chapterFilm(version, false, false)
		got, err := io.ReadAll(Reader(bytes.NewReader(file), Patches(bytes.NewReader(file))))
		if err != nil {
			t.Fatal(err)
		}
		want := bytes.Clone(file)
		copy(want[bytes.Index(file, []byte("chap")):], "free")
		if !bytes.Equal(got, want) {
			t.Fatalf("version %d: the served film is not the original with one reference hidden", version)
		}
	}
}

// A chapter track that plays by default would be shown as a picture or a
// subtitle once nothing calls it a chapter track, so its reference stays.
func TestAFilmWhoseChapterTrackIsEnabledIsServedUnchanged(t *testing.T) {
	for _, on := range [][2]bool{{true, false}, {false, true}} {
		if p := Patches(bytes.NewReader(chapterFilm(0, on[0], on[1]))); len(p) != 0 {
			t.Fatalf("enabled %v: patches = %v, want none", on, p)
		}
	}
}

// A reference naming more tracks than the scan reads, a track the film does
// not hold, or a part of an id says nothing certain, so it stays.
func TestAChapterReferenceThatCannotBeReadStays(t *testing.T) {
	for name, ids := range map[string][]byte{
		"missing track": trackIDs(7),
		"no track":      nil,
		"part of an id": {0, 0, 0, 8, 0},
		"too many":      bytes.Repeat(trackIDs(8), maxChapterTracks+1),
	} {
		moov := testBox("moov",
			testBox("trak", trackHeader(0, 1, true), testBox("tref", testBox("chap", ids))),
			testBox("trak", trackHeader(0, 8, false)))
		file := append(testBox("ftyp", []byte("isom")), moov...)
		if p := Patches(bytes.NewReader(file)); len(p) != 0 {
			t.Fatalf("%s: patches = %v, want none", name, p)
		}
	}
}

// One film can owe both corrections, and each lands on its own box.
func TestAFilmCanOweBothCorrections(t *testing.T) {
	hevc := testBox("mdia", testBox("minf", testBox("stbl",
		sampleDescription(testBox(HEV1, make([]byte, 20))))))
	moov := testBox("moov",
		testBox("trak", trackHeader(0, 1, true), testBox("tref", testBox("chap", trackIDs(8))), hevc),
		testBox("trak", trackHeader(0, 8, false)))
	file := append(testBox("ftyp", []byte("isom")), moov...)
	got, err := io.ReadAll(Reader(bytes.NewReader(file), Patches(bytes.NewReader(file))))
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(file)
	copy(want[bytes.Index(file, []byte("chap")):], "free")
	copy(want[bytes.Index(file, []byte(HEV1)):], HVC1)
	if !bytes.Equal(got, want) {
		t.Fatal("the served film does not carry both corrections alone")
	}
}
