// Destination side of a server-to-server migration: the routes that accept
// another server's data. Every route but the session handshake is authorised by
// the session token, never a device token: the users import replaces every
// account, so a device token would be destroyed by the very call that depends
// on it.
package api

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/klauspost/compress/zstd"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/shareid"
)

// migrateBodyLimit caps the JSON bodies (share records, user sets, hash lists).
// Blob bodies are streamed and are NOT subject to it.
const migrateBodyLimit = 32 << 20

// migrateAuth guards every import route with the session token.
func (m *migration) migrateAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.sessions == nil || !m.sessions.Valid(bearerToken(r)) {
			writeError(w, http.StatusUnauthorized, "invalid or missing migration session token")
			return
		}
		next(w, r)
	})
}

func (m *migration) migrateOpenSession(w http.ResponseWriter, r *http.Request) {
	if m.sessions == nil {
		writeError(w, http.StatusNotFound, "migration is not enabled on this server")
		return
	}
	var in struct {
		SourceServerID string `json:"sourceServerID"`
		Version        string `json:"version"`
		Schema         int    `json:"schema"`
		BytesExpected  int64  `json:"bytesExpected"`
		SharesExpected int64  `json:"sharesExpected"`
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	if in.SourceServerID == "" {
		writeError(w, http.StatusBadRequest, "sourceServerID is required")
		return
	}
	// Version and schema must match exactly. There is no migration protocol
	// across versions, and pretending otherwise would corrupt a data volume.
	if in.Version != m.version {
		writeErrorCode(w, http.StatusConflict, "version-mismatch",
			"destination runs "+m.version+", source runs "+in.Version)
		return
	}
	if in.Schema != metadb.SchemaVersion {
		writeErrorCode(w, http.StatusConflict, "schema-mismatch",
			"destination schema "+strconv.Itoa(metadb.SchemaVersion)+
				", source schema "+strconv.Itoa(in.Schema))
		return
	}
	// The destination must be empty, or a mis-aimed migration would bury a
	// live server under someone else's shares.
	if _, open := m.sessions.Current(); !open {
		shares, _, err := m.db.Totals()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if shares > 0 {
			writeErrorCode(w, http.StatusConflict, "not-empty",
				"this server already holds shares; migration targets must be empty")
			return
		}
	}

	s, err := m.sessions.Open(in.SourceServerID, in.BytesExpected, in.SharesExpected)
	if errors.Is(err, migrate.ErrSessionBusy) {
		writeErrorCode(w, http.StatusConflict, "session-busy", err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The sweeps stay off until finalize, or they would mistake a
	// half-imported share for an abandoned one.
	m.fs.SetImporting(true)
	log.Printf("migrate: import session open for source %s", in.SourceServerID)
	writeJSON(w, http.StatusOK, map[string]any{"token": s.Token, "openedAt": s.OpenedAt})
}

func (m *migration) migrateBlobsMissing(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hashes []string `json:"hashes"`
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	missing, err := missingHashes(m.db, m.fs, sharefs.KindMigrate, "", in.Hashes)
	if err != nil {
		writeDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": missing})
}

func (m *migration) migratePutBlob(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	offset, ok := headerInt(w, r, "Upload-Offset")
	if !ok {
		return
	}
	total, ok := headerInt(w, r, "Upload-Total")
	if !ok {
		return
	}
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody already wrote the response
	}
	defer cleanup()

	writeStagedResult(w, m.fs, sharefs.KindMigrate, "", hash, body, offset, total)
}

// headerInt reads an optional non-negative integer header. Absent = 0.
func headerInt(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	v := r.Header.Get(name)
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		writeError(w, http.StatusBadRequest, "invalid "+name)
		return 0, false
	}
	return n, true
}

// migratePutShare lands one record verbatim: same id, same slugs, same owner.
// Unlike the restore route there is no ownership rewrite and no quota, and
// the accounts were seeded first, so an owner this destination does not hold
// is the source and destination disagreeing about who exists.
func (m *migration) migratePutShare(w http.ResponseWriter, r *http.Request) {
	var rec metadb.ShareRecord
	if !decodeJSONBody(w, r, migrateBodyLimit, &rec) {
		return
	}
	if rec.ID != r.PathValue("id") || !shareid.ValidID(rec.ID) {
		writeError(w, http.StatusBadRequest, "share id in the body does not match the path")
		return
	}
	importRecord(m.db, m.fs, w, sharefs.KindMigrate, "", rec, nil, func() {
		writeJSON(w, http.StatusOK, map[string]any{"id": rec.ID, "files": len(rec.Files)})
	})
}

func (m *migration) migrateDeleteShare(w http.ResponseWriter, r *http.Request) {
	// Idempotent: a share already absent is a success, so a retried delete does
	// not fail the delta pass.
	id := r.PathValue("id")
	if err := m.db.DeleteShare(id); err != nil && !errors.Is(err, metadb.ErrNotFound) {
		writeDBError(w, err)
		return
	}
	if err := m.fs.RemoveShare(id); err != nil {
		writeDBError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *migration) migratePutUsers(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Users []metadb.UserRecord `json:"users"`
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	if len(in.Users) == 0 {
		writeError(w, http.StatusBadRequest, "refusing to import an empty account set")
		return
	}
	if err := m.db.ImportUsers(in.Users); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("migrate: imported %d account(s)", len(in.Users))
	writeJSON(w, http.StatusOK, map[string]any{"users": len(in.Users)})
}

func (m *migration) migratePutIdentity(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Secret string `json:"secret"` // base64
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	secret, err := base64.StdEncoding.DecodeString(in.Secret)
	if err != nil {
		writeError(w, http.StatusBadRequest, "secret is not valid base64")
		return
	}
	if err := m.fs.SetSecret(secret); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("migrate: server identity adopted, serverID now %s", m.fs.ServerID())
	writeJSON(w, http.StatusOK, map[string]any{"serverID": m.fs.ServerID()})
}

func (m *migration) migrateFinalize(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CustomDNS *ddns.HTTPConfig `json:"customDNS,omitempty"`
		Domain    string           `json:"domain,omitempty"`
		// Certs are CertMagic storage entries: relative path → base64 bytes.
		Certs map[string]string `json:"certs,omitempty"`
		// DDNS is the source's free name, handed over here because this is
		// already where the domain and its certificates change hands. Exactly
		// one server may heartbeat for a name: two holding the same token
		// would each post their own address and the name would flap between a
		// live box and a dead one.
		DDNS *struct {
			Name  string `json:"name"`
			Token string `json:"token"`
		} `json:"ddns,omitempty"`
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	if in.CustomDNS != nil {
		if err := in.CustomDNS.Validate(); err != nil || in.CustomDNS.Domain != in.Domain || in.DDNS != nil {
			writeError(w, 400, "invalid custom DNS handover")
			return
		}
	}
	// A half-filled handover is refused before anything is written: a name
	// with no token could never be updated, and the destination would hold
	// an address it silently loses after sixty days.
	if in.DDNS != nil && (in.DDNS.Name == "" || in.DDNS.Token == "") {
		writeError(w, http.StatusBadRequest, "ddns: a name and its token are both required")
		return
	}
	if err := m.writeCertAssets(in.Certs); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if in.Domain != "" && m.dom != nil {
		// Adopt, not Set: the record still points at the SOURCE at this instant
		// and only moves once this server can answer for the domain. Set's
		// points-here check would deadlock that, and it is the wrong check here
		// anyway - the source controls the domain and is handing over a
		// certificate it already holds for it.
		if err := m.dom.Adopt(in.Domain); err != nil {
			writeErrorCode(w, http.StatusConflict, "domain", err.Error())
			return
		}
	}
	// The free name's Set must not land before the certificate and domain work
	// above succeeds: the importing flag is in-memory only, and a server
	// restart resumes the heartbeat for whatever name is on disk regardless
	// of how finalize ended. Setting the name any earlier risks a failure at
	// either step, followed by a restart, leaving this server on the same
	// token the source is still heartbeating for, and the name's A record
	// alternating between the two of them. A retried finalize loses nothing
	// by waiting: the source keeps its own name until this call succeeds,
	// and a retry resends the same name and token.
	if in.DDNS != nil && m.ddns != nil {
		if err := m.ddns.Store().Set(in.DDNS.Name, in.DDNS.Token); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// A free name is served under its own certificate, independent of
		// the domain above: without this the name has no certificate here
		// until this box happens to restart, and every link issued under it
		// fails the TLS handshake from the moment the first heartbeat moves
		// the A record to this server.
		if m.dom != nil && m.dom.Manage != nil {
			if err := m.dom.Manage(ddns.FQDN(in.DDNS.Name)); err != nil {
				log.Printf("ddns: getting a certificate for %s: %v", ddns.FQDN(in.DDNS.Name), err)
			}
		}
		// Manage is ManageAsync and its error is only logged, so Start does
		// not wait for the certificate to land: the heartbeat loop and the
		// ACME challenge proceed concurrently, same as the certificate this
		// server manages for its own domain at boot.
	}
	if m.ddns != nil {
		if err := m.ddns.ImportHTTP(in.CustomDNS); err != nil {
			writeError(w, 500, "could not persist DNS handover")
			return
		}
	}
	if err := m.sessions.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	m.fs.SetImporting(false)
	if m.ddns != nil {
		m.ddns.Start(context.Background())
	}
	log.Printf("migrate: import finalized (domain %q)", in.Domain)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "serverID": m.fs.ServerID()})
}

func (m *migration) migrateState(w http.ResponseWriter, r *http.Request) {
	fps, err := m.db.Fingerprints()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"shares": len(fps), "fingerprints": fps, "serverID": m.fs.ServerID(),
	})
}

// writeCertAssets lands the source's certificate for the domain, so the
// destination can serve it the instant DNS moves instead of racing ACME (whose
// challenge needs the DNS that needs a working box).
func (m *migration) writeCertAssets(certs map[string]string) error {
	for rel, b64 := range certs {
		// filepath.IsLocal(".") is true, so reject the dot segment explicitly.
		if rel == "." || !filepath.IsLocal(rel) {
			return fmt.Errorf("refusing cert asset path %q", rel)
		}
		data, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("cert asset %s: %w", rel, err)
		}
		dst := filepath.Join(m.dep.DataDir, "certmagic", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// decodeBody returns the request body, transparently zstd-decoded, and reports
// whether it was decoded: a decoded stream's Content-Length describes the WIRE
// bytes, so callers that care about the original length must discard it. The
// returned cleanup MUST be called; it returns the pooled decoder. On an error
// it has already written the response.
//
// Every route that accepts an encoded body goes through this, so the pool
// lifetime (that Reset(nil) before putting it back, which otherwise leaves a
// pooled decoder holding a reference to a finished request body) has exactly
// one implementation.
func decodeBody(w http.ResponseWriter, r *http.Request) (body io.Reader, cleanup func(), decoded bool, err error) {
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "", "identity":
		return r.Body, func() {}, false, nil
	case "zstd":
		zr := zstdDecoders.Get().(*zstd.Decoder)
		if err := zr.Reset(r.Body); err != nil {
			zstdDecoders.Put(zr)
			writeError(w, http.StatusBadRequest, "invalid zstd stream")
			return nil, nil, false, err
		}
		return zstdBody{zr}, func() {
			zr.Reset(nil) // drop the request-body reference before pooling
			zstdDecoders.Put(zr)
		}, true, nil
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported Content-Encoding "+enc)
		return nil, nil, false, errors.New("unsupported encoding")
	}
}

// migratePutSidecars puts back one share's gallery tiles during a migration.
// Same tar and same rules as the restore route; they differ only in how the
// caller proved it may write here, a migration session token rather than an
// owner's bearer.
//
// The share must already exist, so the controller sends this after the record.
func (m *migration) migratePutSidecars(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := m.db.ShareCapped(id, 1); err != nil {
		writeError(w, http.StatusNotFound, "share not found")
		return
	}
	holds := func(slug string) bool {
		_, err := m.db.ResolveSlug(id, slug)
		return err == nil
	}
	readSidecarTar(m.fs, w, r, id, holds,
		func(hdr *tar.Header) string { return thumbSidecarSlug(hdr.Name) })
}
