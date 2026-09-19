// Source side of a server-to-server migration: the admin routes that start,
// watch, cut over and cancel a migration. The work itself runs DETACHED in a
// goroutine, exactly like provisioning — a client network cut must not be able
// to kill a migration that is hours into someone's only copy of their data.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
)

// backendSource is the half of this server a migration reads: its rows and
// its bytes, behind the controller's own interface so the state machine can
// be stood up without a whole server.
type backendSource struct {
	db *metadb.DB
	fs *dropfs.FS
}

func (s backendSource) Fingerprints() (map[string]metadb.Fingerprint, error) {
	return s.db.Fingerprints()
}
func (s backendSource) Export(id string) (metadb.DropRecord, error) { return s.db.Export(id) }
func (s backendSource) ExportUsers() ([]metadb.UserRecord, error)   { return s.db.ExportUsers() }

func (s backendSource) OpenFile(id, rel string) (io.ReadCloser, int64, error) {
	f, fi, err := s.fs.Open(id, rel)
	if err != nil {
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func (s backendSource) ThumbSlugs(id string) (map[string]bool, error) { return s.fs.ThumbSlugs(id) }
func (s backendSource) Thumb(id, slug string) ([]byte, error)         { return s.fs.Thumb(id, slug) }
func (s backendSource) Secret() []byte                                { return s.fs.Secret() }
func (s backendSource) SetReadOnly(v bool)                            { s.fs.SetReadOnly(v) }
func (s backendSource) ServerID() string                              { return s.fs.ServerID() }
func (s backendSource) SchemaVersion() int                            { return metadb.SchemaVersion }
func (s backendSource) Totals() (int, int64, error)                   { return s.db.Totals() }

// migrateCtl guards the single in-flight controller.
type migrateCtl struct {
	mu sync.Mutex
	ct *migrate.Controller
}

// refuseReadOnly blocks mutating routes while the server is read-only, which
// is what a migration cutover switches on.
//
// Reads are untouched on purpose: the source must keep serving downloads for as
// long as DNS still points at it, or the cutover would be visible to every
// recipient holding a link.
func refuseReadOnly(fs *dropfs.FS, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fs.ReadOnly() {
			writeErrorCode(w, http.StatusConflict, "read-only",
				"this server is moving to a new server and is not accepting changes")
			return
		}
		next(w, r)
	}
}

func (m *migration) migrateStatePath() string {
	return filepath.Join(m.dep.DataDir, "migration.json")
}

func (m *migration) controller() *migrate.Controller {
	m.ctl.mu.Lock()
	defer m.ctl.mu.Unlock()
	return m.ctl.ct
}

// liveController returns the running controller, rebuilding one from the
// persisted state when this process has none.
//
// A migration outlives the process that started it — the copy can run for
// hours, and a reboot, a deploy or an OOM in between is ordinary. Without this,
// the cutover answered 409 "no migration is running" forever after any restart,
// even though migration.json still held everything needed to finish: the
// destination's URL and its session token. The state is persisted precisely so
// this survives; only this path failed to read it.
func (m *migration) liveController() *migrate.Controller {
	if ct := m.controller(); ct != nil {
		return ct
	}
	st, _ := migrate.LoadState(m.migrateStatePath())
	if st.DestBaseURL == "" || st.DestToken == "" {
		return nil // nothing was ever started here
	}
	ct := m.newController(migrate.NewClient(st.DestBaseURL, st.DestToken))
	m.setController(ct)
	return ct
}

func (m *migration) setController(ct *migrate.Controller) {
	m.ctl.mu.Lock()
	defer m.ctl.mu.Unlock()
	m.ctl.ct = ct
}

// newController builds a Controller wired so exactly one server ever
// heartbeats for a free name across a cutover: this server stops BEFORE the
// finalize attempt, not after it succeeds, and only resumes if the attempt
// fails. Stopping only on success would leave a window where the destination
// has already started its own heartbeat while this server is still posting
// too; stopping first instead risks a window where neither side posts,
// which is tolerable, since a name survives sixty days of silence.
func (m *migration) newController(c *migrate.Client) *migrate.Controller {
	ct := migrate.NewController(backendSource{db: m.db, fs: m.fs}, c, m.migrateStatePath(), m.version)
	ct.BeforeHandover = func() {
		if m.ddns != nil {
			m.ddns.Stop()
		}
	}
	ct.AfterHandover = func(err error) {
		if m.ddns == nil {
			return
		}
		if err != nil {
			// The destination never took the name, so this server must go
			// on holding it.
			m.ddns.Start(context.Background())
			return
		}
		if cerr := m.ddns.Store().Clear(); cerr != nil {
			log.Printf("migrate: clearing this server's ddns state after handover: %v", cerr)
		}
	}
	return ct
}

func (m *migration) migrateStart(w http.ResponseWriter, r *http.Request) {
	if m.dep.DataDir == "" {
		writeError(w, http.StatusNotFound, "migration is not enabled on this server")
		return
	}
	var in struct {
		DestBaseURL  string `json:"destBaseURL"`
		DestToken    string `json:"destToken"`
		DestServerID string `json:"destServerID"`
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	if in.DestBaseURL == "" || in.DestToken == "" {
		writeError(w, http.StatusBadRequest, "destBaseURL and destToken are required")
		return
	}
	if st, _ := migrate.LoadState(m.migrateStatePath()); st.Active() {
		writeErrorCode(w, http.StatusConflict, "migrating", "a migration is already running")
		return
	}

	ct := m.newController(migrate.NewClient(strings.TrimSuffix(in.DestBaseURL, "/"), in.DestToken))
	m.setController(ct)

	// Detached: context.Background(), NOT the request context. The request is
	// about to end; the migration must not.
	go func() {
		if err := ct.Run(context.Background()); err != nil {
			log.Printf("migrate: run ended: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "started"})
}

func (m *migration) migrateStatus(w http.ResponseWriter, r *http.Request) {
	if ct := m.controller(); ct != nil {
		writeJSON(w, http.StatusOK, ct.Snapshot())
		return
	}
	// No live controller (fresh boot): the state file is the truth.
	st, _ := migrate.LoadState(m.migrateStatePath())
	writeJSON(w, http.StatusOK, st)
}

func (m *migration) migrateCutover(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain string `json:"domain"`
	}
	// The body is optional here (a cutover with no domain to hand over sends
	// none), so a decode failure is not an error, unlike every other migrate
	// route. Explicitly discarded rather than left to read as an oversight.
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, migrateBodyLimit)).Decode(&in)
	ct := m.liveController()
	if ct == nil {
		writeErrorCode(w, http.StatusConflict, "not-migrating", "no migration is running")
		return
	}
	certs, err := m.readCertAssets(in.Domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The zero value when this server holds no free name: Client.Finalize
	// omits the "ddns" key rather than sending an empty one, so a migration
	// from a server with no name never invents one on the destination.
	var free ddns.State
	if m.ddns != nil {
		free = m.ddns.Store().Snapshot()
	}
	go func() {
		if err := ct.Cutover(context.Background(), in.Domain, certs, free); err != nil {
			log.Printf("migrate: cutover ended: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "cutting over"})
}

func (m *migration) migrateRollback(w http.ResponseWriter, r *http.Request) {
	if ct := m.liveController(); ct != nil {
		ct.Rollback()
	} else {
		m.fs.SetReadOnly(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "rolled back"})
}

func (m *migration) migrateCancel(w http.ResponseWriter, r *http.Request) {
	if ct := m.liveController(); ct != nil {
		ct.Cancel()
	} else {
		m.fs.SetReadOnly(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "cancelled"})
}

// migrateProbe answers "can THIS server reach that one?".
//
// The question the client cannot answer: it is often on the same LAN as the
// destination, where reaching it proves nothing about whether the source can.
// Returns only a verdict and a short reason — never the response body, so an
// admin cannot turn their own server into a general-purpose fetcher.
func (m *migration) migrateProbe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL string `json:"url"`
	}
	if !decodeJSONBody(w, r, migrateBodyLimit, &in) {
		return
	}
	if in.URL == "" {
		writeError(w, http.StatusBadRequest, "url is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET",
		strings.TrimSuffix(in.URL, "/")+"/api/health", nil)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"reachable": false, "error": err.Error()})
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"reachable": false, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]any{"reachable": false,
			"error": fmt.Sprintf("health returned %d", resp.StatusCode)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reachable": true})
}

// migrateFinish retires this server: it stays read-only and stops being the one
// people reach. Its data is untouched — the box is destroyed separately and
// deliberately, by the operator.
func (m *migration) migrateFinish(w http.ResponseWriter, r *http.Request) {
	m.fs.SetReadOnly(true)
	log.Printf("migrate: finished; this server is retired and stays read-only")
	writeJSON(w, http.StatusOK, map[string]any{"status": "retired"})
}

// readCertAssets collects the CertMagic files for domain, so the destination can
// serve it the instant DNS moves instead of racing ACME — whose challenge needs
// the DNS record that needs a working box.
func (m *migration) readCertAssets(domain string) (map[string][]byte, error) {
	if domain == "" || m.dep.DataDir == "" {
		return nil, nil
	}
	root := filepath.Join(m.dep.DataDir, "certmagic")
	out := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		// Only this domain's assets: the source's IP certificate is for an
		// address the destination does not have.
		if !strings.Contains(p, domain) {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = data
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return out, err
}
