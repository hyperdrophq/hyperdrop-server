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
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/store"
)

// migrateCtl guards the single in-flight controller.
type migrateCtl struct {
	mu sync.Mutex
	ct *migrate.Controller
}

// refuseReadOnly blocks mutating routes while the store is read-only, which is
// what a migration cutover switches on.
//
// Reads are untouched on purpose: the source must keep serving downloads for as
// long as DNS still points at it, or the cutover would be visible to every
// recipient holding a link.
func refuseReadOnly(st *store.Store, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st.ReadOnly() {
			writeErrorCode(w, http.StatusConflict, "read-only",
				"this server is moving to a new server and is not accepting changes")
			return
		}
		next(w, r)
	}
}

func (h *handler) migrateStatePath() string {
	return filepath.Join(h.dep.DataDir, "migration.json")
}

func (h *handler) controller() *migrate.Controller {
	h.mctl.mu.Lock()
	defer h.mctl.mu.Unlock()
	return h.mctl.ct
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
func (h *handler) liveController() *migrate.Controller {
	if ct := h.controller(); ct != nil {
		return ct
	}
	st, _ := migrate.LoadState(h.migrateStatePath())
	if st.DestBaseURL == "" || st.DestToken == "" {
		return nil // nothing was ever started here
	}
	ct := h.newController(migrate.NewClient(st.DestBaseURL, st.DestToken))
	h.setController(ct)
	return ct
}

func (h *handler) setController(ct *migrate.Controller) {
	h.mctl.mu.Lock()
	defer h.mctl.mu.Unlock()
	h.mctl.ct = ct
}

// newController builds a Controller wired so exactly one server ever
// heartbeats for a free name across a cutover: this server stops BEFORE the
// finalize attempt, not after it succeeds, and only resumes if the attempt
// fails. Stopping only on success would leave a window where the destination
// has already started its own heartbeat while this server is still posting
// too; stopping first instead risks a window where neither side posts,
// which is tolerable, since a name survives sixty days of silence.
func (h *handler) newController(c *migrate.Client) *migrate.Controller {
	ct := migrate.NewController(h.st, h.um, c, h.migrateStatePath(), h.version)
	ct.BeforeHandover = func() {
		if h.ddns != nil {
			h.ddns.Stop()
		}
	}
	ct.AfterHandover = func(err error) {
		if h.ddns == nil {
			return
		}
		if err != nil {
			// The destination never took the name, so this server must go
			// on holding it.
			h.ddns.Start(context.Background())
			return
		}
		if cerr := h.ddns.Store().Clear(); cerr != nil {
			log.Printf("migrate: clearing this server's ddns state after handover: %v", cerr)
		}
	}
	return ct
}

func (h *handler) migrateStart(w http.ResponseWriter, r *http.Request) {
	if h.dep.DataDir == "" {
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
	if st, _ := migrate.LoadState(h.migrateStatePath()); st.Active() {
		writeErrorCode(w, http.StatusConflict, "migrating", "a migration is already running")
		return
	}

	ct := h.newController(migrate.NewClient(strings.TrimSuffix(in.DestBaseURL, "/"), in.DestToken))
	h.setController(ct)

	// Detached: context.Background(), NOT the request context. The request is
	// about to end; the migration must not.
	go func() {
		if err := ct.Run(context.Background()); err != nil {
			log.Printf("migrate: run ended: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "started"})
}

func (h *handler) migrateStatus(w http.ResponseWriter, r *http.Request) {
	if ct := h.controller(); ct != nil {
		writeJSON(w, http.StatusOK, ct.Snapshot())
		return
	}
	// No live controller (fresh boot): the state file is the truth.
	st, _ := migrate.LoadState(h.migrateStatePath())
	writeJSON(w, http.StatusOK, st)
}

func (h *handler) migrateCutover(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain string `json:"domain"`
	}
	// The body is optional here (a cutover with no domain to hand over sends
	// none), so a decode failure is not an error, unlike every other migrate
	// route. Explicitly discarded rather than left to read as an oversight.
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, migrateBodyLimit)).Decode(&in)
	ct := h.liveController()
	if ct == nil {
		writeErrorCode(w, http.StatusConflict, "not-migrating", "no migration is running")
		return
	}
	certs, err := h.readCertAssets(in.Domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The zero value when this server holds no free name: Client.Finalize
	// omits the "ddns" key rather than sending an empty one, so a migration
	// from a server with no name never invents one on the destination.
	var free ddns.State
	if h.ddns != nil {
		free = h.ddns.Store().Snapshot()
	}
	go func() {
		if err := ct.Cutover(context.Background(), in.Domain, certs, free); err != nil {
			log.Printf("migrate: cutover ended: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "cutting over"})
}

func (h *handler) migrateRollback(w http.ResponseWriter, r *http.Request) {
	if ct := h.liveController(); ct != nil {
		ct.Rollback()
	} else {
		h.st.SetReadOnly(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "rolled back"})
}

func (h *handler) migrateCancel(w http.ResponseWriter, r *http.Request) {
	if ct := h.liveController(); ct != nil {
		ct.Cancel()
	} else {
		h.st.SetReadOnly(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "cancelled"})
}

// migrateProbe answers "can THIS server reach that one?".
//
// The question the client cannot answer: it is often on the same LAN as the
// destination, where reaching it proves nothing about whether the source can.
// Returns only a verdict and a short reason — never the response body, so an
// admin cannot turn their own server into a general-purpose fetcher.
func (h *handler) migrateProbe(w http.ResponseWriter, r *http.Request) {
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
func (h *handler) migrateFinish(w http.ResponseWriter, r *http.Request) {
	h.st.SetReadOnly(true)
	log.Printf("migrate: finished; this server is retired and stays read-only")
	writeJSON(w, http.StatusOK, map[string]any{"status": "retired"})
}

// readCertAssets collects the CertMagic files for domain, so the destination can
// serve it the instant DNS moves instead of racing ACME — whose challenge needs
// the DNS record that needs a working box.
func (h *handler) readCertAssets(domain string) (map[string][]byte, error) {
	if domain == "" || h.dep.DataDir == "" {
		return nil, nil
	}
	root := filepath.Join(h.dep.DataDir, "certmagic")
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
