package dsmpage

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func (r *saveRig) storage(method, path string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(""))
	req.Header.Set("X-SYNO-TOKEN", "tok")
	w := httptest.NewRecorder()
	New(r.deps).ServeHTTP(w, req)
	return w
}

// onVolume1 points the shared folder's link at a folder under a volume1
// directory, as DSM keeps shared folders, and answers the resolved path.
func (r *saveRig) onVolume1() string {
	r.t.Helper()
	dir := filepath.Join(r.root, "volume1", "hyperdrop")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	link := filepath.Join(r.root, "shares", "hyperdrop")
	os.Remove(link)
	if err := os.Symlink(dir, link); err != nil {
		r.t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		r.t.Fatal(err)
	}
	return resolved
}

func decodeMap(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return m
}

func TestStorageNamesTheFolderItsVolumeAndTheFreeSpace(t *testing.T) {
	r := newSaveRig(t, freeConf)
	want := r.onVolume1()
	w := r.storage(http.MethodGet, "/api/storage")
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	m := decodeMap(t, w)
	if m["folder"] != "hyperdrop" || m["path"] != want || m["volume"] != "/volume1" || m["available"] != true || m["locked"] != nil {
		t.Fatalf("%v", m)
	}
	if free, ok := m["freeBytes"].(float64); !ok || free <= 0 {
		t.Fatalf("freeBytes %v", m["freeBytes"])
	}
}

func TestStorageOfALockedFolderSaysSo(t *testing.T) {
	r := newSaveRig(t, freeConf)
	os.Remove(filepath.Join(r.root, "shares", "hyperdrop"))
	m := decodeMap(t, r.storage(http.MethodGet, "/api/storage"))
	if m["folder"] != "hyperdrop" || m["available"] != true || m["locked"] != true || m["text"] != lockedText || m["path"] != nil || m["freeBytes"] != nil {
		t.Fatalf("%v", m)
	}
}

func TestStorageIsUnavailableWithoutASharedFolder(t *testing.T) {
	r := newSaveRig(t, "HYPERDROP_DOMAIN=\nHYPERDROP_DDNS_NAME=alice\nHYPERDROP_HTTP_ADDR=:8080\nHYPERDROP_HTTPS_ADDR=:8443\n")
	if got := strings.TrimSpace(r.storage(http.MethodGet, "/api/storage").Body.String()); got != `{"available":false}` {
		t.Fatal(got)
	}
}

func TestTheMoveRouteIsGone(t *testing.T) {
	r := newSaveRig(t, freeConf)
	if w := r.storage(http.MethodPost, "/api/storage/move"); w.Code != http.StatusNotFound {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestStoppingForAMoveStopsHyperDropAndRecordsIt(t *testing.T) {
	r := newSaveRig(t, freeConf)
	w := r.storage(http.MethodPost, "/api/storage/stop")
	if w.Code != http.StatusAccepted || len(r.workers) != 1 {
		t.Fatalf("%d %s %v", w.Code, w.Body, r.workers)
	}
	if c := r.lastChange(); c.State != "applying" || c.Job != "stop-for-move" {
		t.Fatalf("%+v", c)
	}
	r.lock.Close()
	res := r.page().apply(r.workers[0], r.svc, r.clk)
	if res.State != "stopped-for-move" || res.Reason != "" || res.Job != "stop-for-move" {
		t.Fatalf("%+v", res)
	}
	if !slices.Equal(r.svc.calls, []string{"stop"}) {
		t.Fatalf("calls %v", r.svc.calls)
	}
	if c := r.lastChange(); c.State != "stopped-for-move" || c.Job != "stop-for-move" {
		t.Fatalf("%+v", c)
	}
	rep := r.get().LastChange
	if rep == nil || rep.State != "stopped-for-move" || rep.Text != "HyperDrop is stopped for a move." {
		t.Fatalf("%+v", rep)
	}
}

func TestStoppingForAMoveThatFailsStartsHyperDropAgain(t *testing.T) {
	r := newSaveRig(t, freeConf)
	r.svc.stops = []error{os.ErrDeadlineExceeded}
	res := r.page().StopForMove(r.svc, r.clk)
	if res.State != "failed" || res.Reason != notStoppedText || !slices.Equal(r.svc.calls, []string{"stop", "start"}) {
		t.Fatalf("%+v %v", res, r.svc.calls)
	}
}

func TestStartingAfterAMoveWaitsForHyperDrop(t *testing.T) {
	r := newSaveRig(t, freeConf)
	r.svc.running, r.svc.healthy = false, false
	w := r.storage(http.MethodPost, "/api/storage/start")
	if w.Code != http.StatusAccepted || len(r.workers) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	r.lock.Close()
	res := r.page().apply(r.workers[0], r.svc, r.clk)
	if res.State != "done" || res.Job != "start" || res.Text() != "HyperDrop is running again." {
		t.Fatalf("%+v", res)
	}
	if !slices.Equal(r.svc.calls, []string{"start"}) {
		t.Fatalf("calls %v", r.svc.calls)
	}
}

func TestStartingAfterAMoveReportsTheStartScriptsReason(t *testing.T) {
	r := newSaveRig(t, freeConf)
	r.svc.running, r.svc.healthy = false, false
	r.svc.starts = []startOutcome{{lastError: lockedText}}
	res := r.page().StartAfterMove(r.svc, r.clk)
	if res.State != "failed" || res.Reason != lockedText || res.Job != "start" {
		t.Fatalf("%+v", res)
	}
	if !slices.Equal(r.svc.calls, []string{"start"}) {
		t.Fatalf("calls %v", r.svc.calls)
	}
}

func TestStorageStopAndStartAnswer409WhileAChangeIsApplying(t *testing.T) {
	r := newSaveRig(t, freeConf)
	lock, busy, err := takeLock(filepath.Join(r.root, "var", ".dsmpage.lock"))
	if err != nil || busy {
		t.Fatal(err, busy)
	}
	defer lock.Close()
	for _, path := range []string{"/api/storage/stop", "/api/storage/start"} {
		w := r.storage(http.MethodPost, path)
		if w.Code != http.StatusConflict || errorText(t, w) != busyText {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if len(r.workers) != 0 || r.exists("var/last-change.json") {
		t.Fatal("a refused request started something")
	}
}
