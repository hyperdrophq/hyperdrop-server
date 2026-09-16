// GET /api/backup: the caller's whole account as one tar stream, the source
// half of backup-and-restore (docs/api.md). The archive is laid out like the
// store itself: manifest.json first, each referenced blob once, then each
// drop's record verbatim. The record carries the bcrypt passwordHash, the
// ONE deliberate exception to "the hash is never sent to any client": restore
// cannot preserve a password the server never saw in plaintext without it,
// and the archive is the owner exporting their own data over an
// authenticated route.
package api

import (
	"archive/tar"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/store"
)

// backupSem caps concurrent backup streams like zipSem caps zips: each one is
// a full-account disk read. Two owners can stream at once; one owner cannot
// hold both slots.
var backupSem = newFairSem(2, 1)

// backupFormatVersion versions the tar LAYOUT (entry names, manifest shape).
// The record format inside it is versioned separately by the data schema.
//
// 3 renames the manifest collection and record paths to drops. Older
// layouts are refused rather than interpreted as an empty backup.
//
// 2 added `sidecars/<id>/<name>` entries. A version-1 reader refuses an
// unknown entry name outright rather than skipping it, which is the right
// behaviour for an archive it cannot fully restore, and is why the number
// moved rather than the shape being added quietly.
const backupFormatVersion = 3

type backupBlob struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type backupDropInfo struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	TotalBytes int64    `json:"totalBytes"`
	Files      int      `json:"files"`
	Hashes     []string `json:"hashes"`
}

type backupManifest struct {
	FormatVersion int              `json:"formatVersion"`
	Schema        int              `json:"schema"`
	ServerVersion string           `json:"serverVersion"`
	Account       string           `json:"account"`
	CreatedAt     time.Time        `json:"createdAt"`
	Blobs         []backupBlob     `json:"blobs"`
	Drops         []backupDropInfo `json:"drops"`
	TotalBytes    int64            `json:"totalBytes"`
	// Domain is the name this server serves, empty when it has none. Links
	// are composed from the serving host, so restore uses it to warn when the
	// target serves a different name: every restored link changes host. It is
	// metadata for that warning, not identity; restore never authenticates it.
	Domain string `json:"domain,omitempty"`
}

// backupArchive streams the caller's drops as a tar. Deliberately NOT
// wrapped in refuseReadOnly: a source frozen for a migration cutover is
// exactly a box someone still wants a backup of.
func (h *handler) backupArchive(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	schema, err := h.st.SchemaVersion()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	all, err := h.st.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// The caller's live drops only: expired ones are dead links, and pending
	// entries have no bytes to carry, so records travel without them.
	var drops []store.Drop
	for _, sh := range all {
		if sh.Owner != u.Username || sh.Expired() {
			continue
		}
		committed := sh.Files[:0:0]
		for _, f := range sh.Files {
			if !f.Pending {
				committed = append(committed, f)
			}
		}
		sh.Files = committed
		drops = append(drops, sh)
	}

	m := backupManifest{
		FormatVersion: backupFormatVersion, Schema: schema,
		ServerVersion: h.version, Account: u.Username,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		Domain:    h.dom.Current(),
	}
	// Blob sizes are captured here in one stat pass; a blob that vanishes
	// before its body streams is zero-padded below (the tar header has
	// already promised the size) and restore's hash check catches it.
	blobSize := map[string]int64{}
	var blobOrder []string
	for _, sh := range drops {
		info := backupDropInfo{ID: sh.ID, Name: sh.Name, Files: len(sh.Files)}
		for _, f := range sh.Files {
			info.TotalBytes += f.Size
			info.Hashes = append(info.Hashes, f.SHA256)
			if _, seen := blobSize[f.SHA256]; seen {
				continue
			}
			src, size, err := h.st.OpenBlob(f.SHA256)
			if err != nil {
				continue // vanished mid-enumeration; the record still names it
			}
			src.Close()
			blobSize[f.SHA256] = size
			blobOrder = append(blobOrder, f.SHA256)
			m.TotalBytes += size
		}
		m.Drops = append(m.Drops, info)
	}
	for _, hash := range blobOrder {
		m.Blobs = append(m.Blobs, backupBlob{SHA256: hash, Size: blobSize[hash]})
	}

	if !backupSem.acquire(r.Context(), u.Username) {
		return // client gave up while waiting for a stream slot
	}
	defer backupSem.release(u.Username)

	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", dispositionHeader(false, "hyperdrop-backup.tar"))
	w.Header().Set("X-Backup-Drops", strconv.Itoa(len(m.Drops)))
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
		size := blobSize[hash]
		if err := tw.WriteHeader(&tar.Header{
			Name: "blobs/" + hash, Mode: 0o644, Size: size, ModTime: now,
		}); err != nil {
			return
		}
		if err := streamBlobPadded(tw, h.st, hash, size); err != nil {
			log.Printf("backup %s: blob %s: %v", u.Username, hash, err)
			return
		}
	}
	for _, sh := range drops {
		record, err := json.Marshal(sh)
		if err != nil {
			log.Printf("backup %s: record %s: %v", u.Username, sh.ID, err)
			return
		}
		if err := writeEntry("drops/"+sh.ID+".json", record); err != nil {
			return
		}
	}
	// The drop's derived files: its poster, and a gallery's tiles and dates.
	// None is a file entry, so none rides the blob stream above, and without
	// this a restored gallery would come back with no pictures in its grid.
	//
	// Best effort per sidecar: one that vanished mid-backup is skipped rather
	// than ending the stream, because everything here can be derived again
	// from files the archive already carries.
	for _, sh := range drops {
		names, err := h.st.SidecarNames(sh.ID)
		if err != nil {
			continue
		}
		for _, name := range names {
			src, size, err := h.st.OpenSidecar(sh.ID, name)
			if err != nil {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(src, size))
			src.Close()
			if err != nil || int64(len(data)) != size {
				continue
			}
			if err := writeEntry("sidecars/"+sh.ID+"/"+name, data); err != nil {
				return
			}
		}
	}
	tw.Close()
}

// streamBlobPadded copies the blob into the tar, zero-filling whatever it
// cannot read: the header already promised size bytes, so padding keeps the
// STREAM valid and restore's hash verification catches the damaged blob.
func streamBlobPadded(tw *tar.Writer, st *store.Store, hash string, size int64) error {
	var copied int64
	if src, _, err := st.OpenBlob(hash); err == nil {
		n, copyErr := store.CopyBuffer(tw, io.LimitReader(src, size))
		src.Close()
		copied = n
		if copyErr != nil && copied >= size {
			return copyErr
		}
	}
	for copied < size {
		chunk := size - copied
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
