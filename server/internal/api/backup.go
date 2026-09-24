// GET /api/backup: the caller's whole account as one tar stream, the source
// half of backup-and-restore (docs/api.md). The archive is laid out the way
// it is restored: manifest.json first, each referenced hash's content once,
// then each share's record, then its gallery tiles. The record carries the
// bcrypt passwordHash, the ONE deliberate exception to "the hash is never
// sent to any client": restore cannot preserve a password the server never
// saw in plaintext without it, and the archive is the owner exporting their
// own data over an authenticated route.
package api

import (
	"archive/tar"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// backupSem caps concurrent backup streams like zipSem caps zips: each one is
// a full-account disk read. Two owners can stream at once; one owner cannot
// hold both slots.
var backupSem = newFairSem(2, 1)

// backupFormatVersion versions the tar LAYOUT (entry names, manifest shape).
// The record format inside it is versioned separately by the data schema.
//
// 4 carries one record per share exported from its rows, which folds the
// linked sources, their filters, the linked slugs and the gallery metadata
// into the record and leaves the sidecar member carrying gallery tiles
// alone.
//
// 3 renamed the manifest collection and record paths to shares. Older
// layouts are refused rather than interpreted as an empty backup.
const backupFormatVersion = 4

type backupBlob struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type backupShareInfo struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	TotalBytes int64    `json:"totalBytes"`
	Files      int      `json:"files"`
	Hashes     []string `json:"hashes"`
}

type backupManifest struct {
	FormatVersion int               `json:"formatVersion"`
	Schema        int               `json:"schema"`
	ServerVersion string            `json:"serverVersion"`
	Account       string            `json:"account"`
	CreatedAt     time.Time         `json:"createdAt"`
	Blobs         []backupBlob      `json:"blobs"`
	Shares        []backupShareInfo `json:"shares"`
	TotalBytes    int64             `json:"totalBytes"`
	// Domain is the name this server serves, empty when it has none. Links
	// are composed from the serving host, so restore uses it to warn when the
	// target serves a different name: every restored link changes host. It is
	// metadata for that warning, not identity; restore never authenticates it.
	Domain string `json:"domain,omitempty"`
}

// blobRef is where one distinct hash's bytes are read from, and how many of
// them the tar header promises.
type blobRef struct {
	shareID, path string
	size          int64
}

// backupArchive streams the caller's shares as a tar. Deliberately NOT
// wrapped in refuseReadOnly: a source frozen for a migration cutover is
// exactly a box someone still wants a backup of.
func (h *handler) backupArchive(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)

	// The caller's live shares only: an expired one is a dead link, so neither
	// its record nor its content rides the archive.
	ids, names, err := h.backupShares(u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	keep := make(map[string]bool, len(ids))
	for _, id := range ids {
		keep[id] = true
	}

	m := backupManifest{
		FormatVersion: backupFormatVersion, Schema: metadb.SchemaVersion,
		ServerVersion: h.version, Account: u.Username,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		Domain:    h.dom.Current(),
	}
	// One walk of the owner's committed files settles both halves of the
	// manifest: what each share holds, and which distinct hashes the stream
	// carries. A hash is named once, at its first appearance, and the file
	// it is read from is remembered with it.
	blobs := map[string]blobRef{}
	var blobOrder []string
	info := map[string]*backupShareInfo{}
	var afterShare, afterPath string
	for {
		page, err := h.db.Hashes(u.Username, afterShare, afterPath, metadb.DefaultHashPage)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if len(page) == 0 {
			break
		}
		for _, ref := range page {
			afterShare, afterPath = ref.ShareID, ref.Path
			if !keep[ref.ShareID] {
				continue
			}
			d := info[ref.ShareID]
			if d == nil {
				d = &backupShareInfo{ID: ref.ShareID, Name: names[ref.ShareID]}
				info[ref.ShareID] = d
			}
			d.Files++
			d.TotalBytes += ref.Size
			d.Hashes = append(d.Hashes, ref.SHA256)
			if _, seen := blobs[ref.SHA256]; seen {
				continue
			}
			blobs[ref.SHA256] = blobRef{shareID: ref.ShareID, path: ref.Path, size: ref.Size}
			blobOrder = append(blobOrder, ref.SHA256)
			m.TotalBytes += ref.Size
		}
	}
	for _, id := range ids {
		if d := info[id]; d != nil {
			m.Shares = append(m.Shares, *d)
			continue
		}
		// A share holding no stored file at all: an empty one, or a linked
		// share, whose record is the whole of it.
		m.Shares = append(m.Shares, backupShareInfo{ID: id, Name: names[id]})
	}
	for _, hash := range blobOrder {
		m.Blobs = append(m.Blobs, backupBlob{SHA256: hash, Size: blobs[hash].size})
	}

	if !backupSem.acquire(r.Context(), u.Username) {
		return // client gave up while waiting for a stream slot
	}
	defer backupSem.release(u.Username)

	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", dispositionHeader(false, "hyperdrop-backup.tar"))
	w.Header().Set("X-Backup-Shares", strconv.Itoa(len(m.Shares)))
	w.Header().Set("X-Backup-Bytes", strconv.FormatInt(m.TotalBytes, 10))

	tw := tar.NewWriter(w)
	now := time.Now()
	writeEntry := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: now,
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	manifest, err := json.Marshal(m)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := writeEntry("manifest.json", manifest); err != nil {
		return // headers sent; the stream is all there is
	}
	for _, hash := range blobOrder {
		ref := blobs[hash]
		if err := tw.WriteHeader(&tar.Header{
			Name: "blobs/" + hash, Mode: 0o644, Size: ref.size, ModTime: now,
		}); err != nil {
			return
		}
		if err := streamBlobPadded(tw, h.fs, ref); err != nil {
			log.Printf("backup %s: blob %s: %v", u.Username, hash, err)
			return
		}
	}
	for _, id := range ids {
		rec, err := h.db.Export(id)
		if err != nil {
			continue // deleted mid-stream; the archive simply does not hold it
		}
		record, err := json.Marshal(rec)
		if err != nil {
			log.Printf("backup %s: record %s: %v", u.Username, id, err)
			return
		}
		if err := writeEntry("shares/"+id+".json", record); err != nil {
			return
		}
	}
	// A gallery's tiles. None is a file entry, so none rides the stream
	// above, and without this a restored gallery would come back with no
	// pictures in its grid.
	//
	// Best effort per tile: one that vanished mid-backup is skipped rather
	// than ending the stream, because everything here can be derived again
	// from files the archive already carries.
	for _, id := range ids {
		held, err := h.fs.ThumbSlugs(id)
		if err != nil || len(held) == 0 {
			continue
		}
		slugs := make([]string, 0, len(held))
		for slug := range held {
			slugs = append(slugs, slug)
		}
		sort.Strings(slugs)
		for _, slug := range slugs {
			data, err := h.fs.Thumb(id, slug)
			if err != nil {
				continue
			}
			if err := writeEntry("sidecars/"+id+"/"+sharefs.ThumbSidecarName(slug), data); err != nil {
				return
			}
		}
	}
	tw.Close()
}

// backupShares pages the owner's live shares, newest first, and answers their
// ids in that order plus each one's name. Both kinds are asked for: an inbox
// is the owner's share like any other, and a backup that skipped it would
// silently lose everything strangers sent them.
func (h *handler) backupShares(owner string) ([]string, map[string]string, error) {
	var ids []string
	names := map[string]string{}
	type row struct {
		id, name string
		created  time.Time
	}
	var rows []row
	for _, kind := range []string{"", kindInbox} {
		cursor := ""
		for {
			page, err := h.db.List(metadb.ListQuery{Owner: owner, Kind: kind,
				After: cursor, MaxFiles: 1, MaxPageFiles: 1})
			if err != nil {
				return nil, nil, err
			}
			for _, d := range page.Shares {
				if d.ExpiresAt != nil && !d.ExpiresAt.After(time.Now()) {
					continue
				}
				rows = append(rows, row{id: d.ID, name: d.Name, created: d.CreatedAt})
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].created.Equal(rows[j].created) {
			return rows[i].created.After(rows[j].created)
		}
		return rows[i].id < rows[j].id
	})
	for _, r := range rows {
		ids = append(ids, r.id)
		names[r.id] = r.name
	}
	return ids, names, nil
}

// streamBlobPadded copies a stored file into the tar, zero-filling whatever
// it cannot read: the header already promised size bytes, so padding keeps
// the STREAM valid and restore's hash verification catches the damage.
func streamBlobPadded(tw *tar.Writer, fs *sharefs.FS, ref blobRef) error {
	var copied int64
	if src, _, err := fs.Open(ref.shareID, ref.path); err == nil {
		n, copyErr := sharefs.CopyBuffer(tw, io.LimitReader(src, ref.size))
		src.Close()
		copied = n
		if copyErr != nil && copied >= ref.size {
			return copyErr
		}
	}
	for copied < ref.size {
		chunk := ref.size - copied
		if chunk > int64(len(zeroPad)) {
			chunk = int64(len(zeroPad))
		}
		n, err := tw.Write(zeroPad[:chunk])
		copied += int64(n)
		if err != nil {
			return err
		}
	}
	return nil
}

var zeroPad [32 << 10]byte
