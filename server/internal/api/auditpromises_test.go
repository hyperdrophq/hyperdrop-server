package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// The audit log's two promises, proven over every row the access, security,
// administration, share and directory tests drive: with the log off, nothing
// a request carries is stored (no audit file, no visitor's address anywhere
// in the data directory); with it on, no secret reaches the file.

// The places in a data directory that keep a request's address by their own
// rule, apart from the audit log: the server log's files, and the status
// file's record of the addresses that sent forwarding headers while they
// were not a trusted proxy. Nothing else may hold one.
const (
	addressKeepingLogs  = "logs"         // <data>/logs, the server log's files
	addressKeepingField = "proxySources" // the status file's field
)

// auditMark starts every value a row or a probe sends as a secret, and the
// observer's own marks: a query parameter and a cookie on every request.
const (
	auditMark       = "MARK-"
	auditMarkQuery  = "auditmark=MARK-query-string"
	auditMarkCookie = "auditmark"
)

// secretMin is the shortest value searched for by value: shorter ones (a
// six-digit code) would match bytes that are not it.
const secretMin = 8

// secretNames are the JSON members, form fields and query parameters whose
// value is a secret: a password, a code, a token, a ticket, a key, a proof.
// A response's "code" beside an "error" is the refusal's code, which an
// entry records as its result, and is not one.
var secretNames = map[string]bool{
	"password": true, "currentpassword": true, "newpassword": true, "totp": true, "code": true,
	"token": true, "invitetoken": true, "rostertoken": true, "pollsecret": true, "secret": true,
	"clientsecret": true, "recoverycodes": true, "proof": true, "key": true, "filekey": true,
	"ticket": true, "session": true, "cookie": true, "state": true, "t": true, "pw": true,
}

// observer wraps a fixture's handler: it records the address every request
// came from and every secret it carried or was answered (a bearer token, a
// cookie's value, a set cookie, a secret member of a JSON body, a form's
// password, a secret query parameter, a file link's key and a paste link's
// token in a path), and when mark is set adds auditMarkQuery to its query and
// the auditMarkCookie cookie.
type observer struct {
	mark bool

	mu      sync.Mutex
	addrs   map[string]bool
	secrets map[string]bool
}

func newObserver(mark bool) *observer {
	return &observer{mark: mark, addrs: map[string]bool{}, secrets: map[string]bool{
		testToken: true, testAdminPassword: true, "alice-pw": true,
	}}
}

// keep records v as a secret searched for by value.
func (o *observer) keep(vs ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, v := range vs {
		if len(v) >= secretMin {
			o.secrets[v] = true
		}
	}
}

func (o *observer) secretList() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for s := range o.secrets {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// addresses is every address a request came from, and httptest's own, which
// a request built without one carries.
func (o *observer) addresses() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := []string{"192.0.2.1"}
	for a := range o.addrs {
		out = append(out, a)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (o *observer) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		o.mu.Lock()
		o.addrs[host] = true
		o.mu.Unlock()
		if o.mark {
			if r.URL.RawQuery != "" {
				r.URL.RawQuery += "&"
			}
			r.URL.RawQuery += auditMarkQuery
			r.RequestURI = r.URL.RequestURI()
			r.AddCookie(&http.Cookie{Name: auditMarkCookie, Value: auditMark + "cookie-value"})
		}
		if auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			o.keep(auth)
		}
		for _, c := range r.Cookies() {
			o.keep(c.Value)
		}
		o.fromURL(r.URL.String())
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			o.fromBody(r.Header.Get("Content-Type"), body, false)
		}
		h.ServeHTTP(w, r)
		rec, ok := w.(*httptest.ResponseRecorder)
		if !ok {
			return
		}
		for _, c := range rec.Result().Cookies() {
			o.keep(c.Value)
		}
		o.fromURL(rec.Header().Get("Location"))
		if o.mark {
			unmark(rec.Header())
		}
		o.fromBody(rec.Header().Get("Content-Type"), rec.Body.Bytes(), true)
	})
}

// unmark takes the observer's query mark out of a redirect's Location, which
// carries a request's query on, so a row that reads the address it is sent
// to (a named site page's) reads it as it is without the mark.
func unmark(h http.Header) {
	loc := h.Get("Location")
	if !strings.Contains(loc, auditMarkQuery) {
		return
	}
	loc = strings.NewReplacer("?"+auditMarkQuery+"&", "?", "&"+auditMarkQuery, "", "?"+auditMarkQuery, "").Replace(loc)
	h.Set("Location", loc)
}

// fromURL keeps the secret query parameters of u and the key or token a
// file link's or a paste link's path carries.
func (o *observer) fromURL(raw string) {
	if raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	for k, vs := range u.Query() {
		if secretNames[strings.ToLower(k)] {
			o.keep(vs...)
		}
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "f" || parts[i] == "login-setup" {
			o.keep(parts[i+1])
		}
	}
}

// fromBody keeps the secrets of a JSON or form body; a response's string
// values that are addresses carrying secrets are read as fromURL reads them.
func (o *observer) fromBody(ctype string, body []byte, response bool) {
	switch {
	case strings.HasPrefix(ctype, "application/x-www-form-urlencoded"):
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return
		}
		for k, vs := range vals {
			if secretNames[strings.ToLower(k)] {
				o.keep(vs...)
			}
		}
	case len(bytes.TrimSpace(body)) > 0 && (body[0] == '{' || body[0] == '['):
		var v any
		if json.Unmarshal(body, &v) == nil {
			o.walk(v, false, response)
		}
	}
}

// walk keeps every string under a secret member of v (secret set when an
// enclosing member is one), and reads every string as an address.
func (o *observer) walk(v any, secret, response bool) {
	switch v := v.(type) {
	case map[string]any:
		_, refusal := v["error"]
		for k, m := range v {
			name := strings.ToLower(k)
			named := secretNames[name] && !(response && refusal && name == "code")
			if d, ok := m.(map[string]any); ok && name == "directory" && !secret {
				o.walkDirectory(d, response)
				continue
			}
			o.walk(m, secret || named, response)
		}
	case []any:
		for _, m := range v {
			o.walk(m, secret, response)
		}
	case string:
		if secret {
			o.keep(v)
		}
		if strings.Contains(v, "/") {
			o.fromURL(v)
		}
	}
}

// walkDirectory walks a company login's directory (directoryOut) as walk
// does, its "state" being the directory's state (none, connecting,
// active), not a sign-in's.
func (o *observer) walkDirectory(d map[string]any, response bool) {
	for k, m := range d {
		name := strings.ToLower(k)
		o.walk(m, secretNames[name] && name != "state", response)
	}
}

// watchRow wraps x's handler with o, and the handler of any fixture the row
// moves onto.
func (o *observer) watchRow(x *rowFix) {
	x.wrap = o.wrap
	x.f.h = o.wrap(x.f.h)
	o.keep(x.f.aliceDevice)
	if code, err := x.f.db.LoginUnlockCode(); err == nil {
		o.keep(code)
	}
}

// keepRowValues keeps the secrets a row carried in its values.
func (o *observer) keepRowValues(x *rowFix) {
	for _, k := range []string{"secret", "recovery", "poll", "proof", "cookie", "raw", "session", "invite"} {
		o.keep(x.vals[k])
	}
}

// watchAccess wraps x's handler with o and keeps the credentials the
// fixture minted before it was wrapped.
func (o *observer) watchAccess(x *accessFix) {
	x.h = o.wrap(x.h)
	o.keep(x.aliceDevice, x.session)
	for _, k := range x.keys {
		o.keep(k)
	}
	for _, c := range []*http.Cookie{x.grantApp, x.grantFile, x.pwGrantFile, x.siteOffFile} {
		o.keep(c.Value)
	}
	if code, err := x.db.LoginUnlockCode(); err == nil {
		o.keep(code)
	}
}

// rowRun is one row's fixture once its row has run: every data directory it
// used (two when the row moved onto a second fixture) and each one's log.
type rowRun struct {
	x    *rowFix
	dirs []string
	logs []*auditlog.Log
}

// runRowWatched runs r against a fresh rowFix, its log on when on, watched by
// o, counting every entry built in built.
func runRowWatched(t *testing.T, r auditRow, on bool, o *observer, built *atomic.Int64) rowRun {
	t.Helper()
	x := newRowFix(t, on)
	o.watchRow(x)
	x.f.hd.auditBuilt = func() { built.Add(1) }
	run := rowRun{x: x, dirs: []string{x.f.dir}, logs: []*auditlog.Log{x.f.hd.auditLog}}
	visits := []*visitTracker{x.f.hd.visits}
	if r.Setup != nil {
		r.Setup(t, x)
	}
	r.Do(t, x)
	o.keepRowValues(x)
	if x.f.dir != run.dirs[0] {
		run.dirs = append(run.dirs, x.f.dir)
		run.logs = append(run.logs, x.f.hd.auditLog)
		visits = append(visits, x.f.hd.visits)
	}
	for _, v := range visits {
		if err := v.flush(); err != nil {
			t.Fatal(err)
		}
	}
	return run
}

// everyRow is every row of the security, administration, share and
// directory tables.
func everyRow() []auditRow {
	return slices.Concat(securityRows, adminRows, shareRows, directoryRows)
}

func TestOffLeavesNothing(t *testing.T) {
	t.Parallel()
	t.Run("access", func(t *testing.T) {
		x := newAccessFix(t, false)
		o := newObserver(false)
		o.watchAccess(x)
		var built atomic.Int64
		x.hd.auditBuilt = func() { built.Add(1) }
		for _, row := range accessRows {
			x.next()
			row.Do(t, x)
		}
		if err := x.hd.visits.flush(); err != nil {
			t.Fatal(err)
		}
		if n := built.Load(); n != 0 || len(x.entries()) != 0 {
			t.Errorf("%d entries built, %d handed to the log, with the log off", n, len(x.entries()))
		}
		wantNothingKept(t, x.dir, o.addresses())
	})
	for _, r := range everyRow() {
		t.Run(r.Name, func(t *testing.T) {
			o := newObserver(false)
			var built atomic.Int64
			run := runRowWatched(t, r, false, o, &built)
			if n := built.Load(); n != 0 || len(run.x.entries()) != 0 {
				t.Errorf("%d entries built, %d handed to the log, with the log off", n, len(run.x.entries()))
			}
			for _, dir := range run.dirs {
				wantNothingKept(t, dir, o.addresses())
			}
		})
	}
}

// wantNothingKept fails when dir holds an audit file, when any file in dir
// holds one of addrs outside the two places that keep addresses by their own
// rule, or when a row of any table of the database holds one.
func wantNothingKept(t *testing.T, dir string, addrs []string) {
	t.Helper()
	for _, name := range auditFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s exists with the log off (%v)", name, err)
		}
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if d.IsDir() {
			if rel == addressKeepingLogs {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b = withoutProxySources(b)
		for _, a := range addrs {
			if holdsAddress(b, a) {
				t.Errorf("%s holds the address %s with the audit log off", rel, a)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wantNoAddressInTables(t, dir, addrs)
}

// auditFiles are the audit log's file and its SQLite sidecars.
var auditFiles = []string{auditlog.FileName, auditlog.FileName + "-wal", auditlog.FileName + "-shm", auditlog.GapFileName}

// withoutProxySources is b, a status file, without its addressKeepingField;
// any other file is b itself.
func withoutProxySources(b []byte) []byte {
	var doc map[string]json.RawMessage
	if json.Unmarshal(b, &doc) != nil {
		return b
	}
	if _, ok := doc[addressKeepingField]; !ok {
		return b
	}
	delete(doc, addressKeepingField)
	out, err := json.Marshal(doc)
	if err != nil {
		return b
	}
	return out
}

// holdsAddress reports whether b holds addr as a whole address: no digit or
// dot runs on into it on either side (a port may follow it).
func holdsAddress(b []byte, addr string) bool {
	part := func(c byte) bool { return c >= '0' && c <= '9' || c == '.' }
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte(addr))
		if j < 0 {
			return false
		}
		at, end := i+j, i+j+len(addr)
		if (at == 0 || !part(b[at-1])) && (end == len(b) || !part(b[end])) {
			return true
		}
		i = at + 1
	}
}

// wantNoAddressInTables fails when any value of any table of dir's database
// is or holds one of addrs, or is an address of its own, as text or as the
// address's bytes. The tables are read from the schema, so a table added
// later is read too.
func wantNoAddressInTables(t *testing.T, dir string, addrs []string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, metadb.FileName)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var raw [][]byte
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil {
			v6 := ip.As16()
			raw = append(raw, ip.AsSlice(), v6[:])
		}
	}
	tables, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		if err := tables.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := tables.Close(); err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		t.Fatal("the database has no tables")
	}
	for _, table := range names {
		rows, err := db.Query(`SELECT * FROM "` + strings.ReplaceAll(table, `"`, `""`) + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				var b []byte
				switch v := v.(type) {
				case string:
					b = []byte(v)
				case []byte:
					b = v
				default:
					continue
				}
				if why := addressIn(b, addrs, raw); why != "" {
					t.Errorf("table %s, column %s holds %s with the audit log off", table, cols[i], why)
				}
			}
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// addressIn names the address value b is or holds: one of addrs as text,
// one of raw as the whole value, or any address as the whole value; "" for
// none.
func addressIn(b []byte, addrs []string, raw [][]byte) string {
	for _, a := range addrs {
		if holdsAddress(b, a) {
			return "the address " + a
		}
	}
	for _, r := range raw {
		if bytes.Equal(b, r) {
			return fmt.Sprintf("the address bytes %x", r)
		}
	}
	s := string(b)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "the address " + s
	}
	return ""
}

// auditBytes is every byte of dir's audit file and its sidecars that exist.
func auditBytes(t *testing.T, dir string) []byte {
	t.Helper()
	var out []byte
	for _, name := range auditFiles {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	return out
}

// wantNoSecret fails when the bytes of dir's audit file, read now and again
// after close (which writes what its queues hold and folds its WAL into
// the file), hold a mark or one of o's secrets; and when there is no file.
func wantNoSecret(t *testing.T, dir string, close func(), o *observer) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, auditlog.FileName)); err != nil {
		t.Fatalf("no audit file with the log on: %v", err)
	}
	before := auditBytes(t, dir)
	close()
	all := append(before, auditBytes(t, dir)...)
	if i := bytes.Index(all, []byte(auditMark)); i >= 0 {
		end := min(len(all), i+40)
		t.Errorf("the audit file holds a mark: %q", all[i:end])
	}
	for _, s := range o.secretList() {
		if bytes.Contains(all, []byte(s)) {
			t.Errorf("the audit file holds the secret %q", s)
		}
	}
}

// forgedRowSecrets sends, against a row fixture, each credential the server
// mints, forged and marked: a bearer token, a web session cookie and a
// paste link's token with the credentials pasted through it.
func forgedRowSecrets(t *testing.T, x *rowFix) {
	t.Helper()
	notServerError(t, "a forged bearer", x.app(t, "GET", "/api/shares", auditMark+"forged-bearer-token", "", ""))
	notServerError(t, "a forged session", x.web(t, "GET", "/api/me", auditMark+"forged-session-cookie", ""))
	notServerError(t, "a forged paste link", x.web(t, "POST", "/api/web/login-setup/"+auditMark+"forged-setup-link", "",
		`{"clientId":"MARK-client-id","clientSecret":"MARK-client-secret","rosterToken":"MARK-roster-token"}`))
	notServerError(t, "a forged step-up", x.app(t, "PATCH", "/api/me/password", x.f.aliceDevice,
		`{"password":"MARK-new-password-9","currentPassword":"MARK-wrong","totp":"MARK-totp"}`, ""))
}

// forgedAccessSecrets sends, against the access fixture, each public
// credential the server mints, forged and marked: a download ticket, a file
// link's key, a grant cookie, a file link's cookie, a visitor cookie and a
// bearer token on a public read, and a share password in the address.
func forgedAccessSecrets(t *testing.T, x *accessFix) {
	t.Helper()
	for _, q := range []accessReq{
		{host: hopFile, target: x.path("download", "linksOff") + "?t=" + auditMark + "forged-ticket"},
		{host: hopFile, target: "/f/" + auditMark + "forged-file-link-key"},
		{host: hopFile, target: x.path("view", "linksOff"),
			cookies: []*http.Cookie{{Name: x.grantFile.Name, Value: auditMark + "forged-grant-cookie"}}},
		{host: hopFile, target: "/f/" + x.keys["pw"],
			cookies: []*http.Cookie{{Name: fileCookieName(x.keys["pw"]), Value: auditMark + "forged-file-cookie"}}},
		{host: hopFile, target: x.path("view", "stored"),
			cookies: []*http.Cookie{{Name: visitorCookie, Value: auditMark + "forged-visitor-cookie"}}},
		{host: hopFile, target: x.path("view", "stored"), token: auditMark + "forged-bearer-token"},
		{host: hopFile, target: x.path("view", "pw") + "?pw=" + auditMark + "wrong-share-password"},
	} {
		notServerError(t, q.target, x.do(t, q))
	}
}

// notServerError fails when rec is a server error; 503 is the links-off
// page's answer.
func notServerError(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code >= 500 && rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("%s = %d %s", what, rec.Code, rec.Body)
	}
}

func TestNoSecretReachesAnEntry(t *testing.T) {
	t.Parallel()
	t.Run("access", func(t *testing.T) {
		x := newAccessFix(t, true)
		o := newObserver(true)
		o.watchAccess(x)
		for _, row := range accessRows {
			x.next()
			row.Do(t, x)
		}
		x.next()
		forgedAccessSecrets(t, x)
		if len(x.entries()) == 0 {
			t.Fatal("the forged credentials wrote no entry: nothing was judged")
		}
		wantNoSecret(t, x.dir, x.hd.auditLog.Close, o)
	})
	t.Run("forged credentials", func(t *testing.T) {
		x := newRowFix(t, true)
		o := newObserver(true)
		o.watchRow(x)
		forgedRowSecrets(t, x)
		wantNoSecret(t, x.f.dir, x.f.hd.auditLog.Close, o)
	})
	t.Run("a SCIM token, its hash and its prefix", func(t *testing.T) {
		x := newRowFix(t, true)
		o := newObserver(true)
		o.watchRow(x)
		id := readySCIMLogin(t, x.f)
		rec := x.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}"))
		must(t, "mint", rec, 200)
		var out scimMinted
		unmarshal(t, rec, &out)
		o.keep(out.Token, scimTokenHash(out.Token))
		if len(x.entries()) == 0 {
			t.Fatal("the mint wrote no entry: nothing was judged")
		}
		wantNoSecret(t, x.f.dir, x.f.hd.auditLog.Close, o)
		if b := auditBytes(t, x.f.dir); bytes.Contains(b, []byte(scimTokenPrefix)) {
			t.Errorf("the audit file holds the token's prefix %q", scimTokenPrefix)
		}
	})
	t.Run("a SAML save and sign-in", func(t *testing.T) {
		s := newSAMLFixture(t)
		a := s.auditOnFor(t)
		o := newObserver(true)
		s.f.h = o.wrap(s.f.h)
		o.keep(string(s.idp.Metadata()))
		o.keep(s.idpCertificates(t)...)
		id := s.createKind(t, "saml")
		body := withFields(s.byAddress(nil), map[string]any{"test": true, "currentPassword": testAdminPassword})
		authURL, cookie := startedTest(t, s.f.req(t, "POST", providerPath(id, "/credentials"), s.session, jsonBody(t, body, false)))
		posted := s.idp.Answer(t, authURL)
		o.keep(posted.Get("SAMLResponse"))
		back := url.Values{"state": {posted.Get("RelayState")}, "SAMLResponse": {posted.Get("SAMLResponse")}}
		landsOn(t, s.callbackAt(t, id, back, cookie), "/app/admin/teams/logins?tested="+id)
		a.waitFor(t, auditlog.ActLoginCredentialsAdopted)
		wantNoSecret(t, s.f.dir, s.f.hd.auditLog.Close, o)
	})
	for _, r := range everyRow() {
		t.Run(r.Name, func(t *testing.T) {
			o := newObserver(true)
			var built atomic.Int64
			run := runRowWatched(t, r, true, o, &built)
			if len(r.Want) > 0 && built.Load() == 0 {
				t.Fatal("the row built no entry: nothing was judged")
			}
			for i, dir := range run.dirs {
				wantNoSecret(t, dir, run.logs[i].Close, o)
			}
		})
	}
}

// A grant cookie never reaches a file link: its gates read the share by the
// key alone (visibleShareID, no request) and prove a password by the link's
// own cookie or ?pw=, so alice's grant cookie for a password share leaves
// her at the link's password form, as a visitor with no entry.
func TestAGrantCookieOpensNoFileLink(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	for _, path := range []string{"/f/" + x.keys["pw"], "/f/" + x.keys["pw"] + "/download"} {
		rec := x.get(t, path, "", x.pwGrantFile)
		wantStatus(t, path, rec, http.StatusOK)
		if strings.Contains(rec.Body.String(), "locked bytes") || !strings.Contains(rec.Body.String(), "<form") {
			t.Errorf("%s with alice's grant cookie answered %.200s, want the password form", path, rec.Body)
		}
	}
	if got := x.entries(); len(got) != 0 {
		t.Errorf("a grant cookie on a file link wrote %+v", got)
	}
}

// Turning the log off while 50 visitors open files: no entry is stamped
// after the switch's answer, and audit-off is the file's last entry.
func TestTurningOffUnderLoad(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, false)
	x.hd.auditLog.Close()
	l := auditlog.New(auditlog.Options{Dir: x.dir})
	t.Cleanup(l.Close)
	if err := l.Start(false, auditlog.KindOperator); err != nil {
		t.Fatal(err)
	}
	x.hd.auditLog = l
	var appended atomic.Int64
	x.hd.auditAppended = func(auditlog.Entry) { appended.Add(1) }
	if rec := doReq(t, x.h, "PATCH", "/api/server/settings", testToken, `{"auditLog":true}`); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}

	const visitors = 50
	var (
		answered  atomic.Bool
		stop      = make(chan struct{})
		after     [visitors]atomic.Int64 // each visitor's requests sent once off had answered
		failures  = make(chan string, visitors)
		wg        sync.WaitGroup
		addresses atomic.Int64
	)
	target := x.path("view", "stored")
	for i := range visitors {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				wasAnswered := answered.Load()
				n := addresses.Add(1)
				r := httptest.NewRequest("GET", target, nil)
				r.Host = hopFile
				r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:4000", n>>16&255, n>>8&255, n&255)
				rec := httptest.NewRecorder()
				x.h.ServeHTTP(rec, r)
				if rec.Code != http.StatusOK {
					failures <- fmt.Sprintf("visitor %d: %d %.200s", i, rec.Code, rec.Body)
					return
				}
				if wasAnswered {
					after[i].Add(1)
				}
			}
		})
	}
	waitLoad := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for !cond() {
			select {
			case f := <-failures:
				close(stop)
				wg.Wait()
				t.Fatal(f)
			default:
			}
			if time.Now().After(deadline) {
				close(stop)
				wg.Wait()
				t.Fatalf("%s: not within 60 s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitLoad("entries while on", func() bool { return appended.Load() >= 2*visitors })

	rec := doReq(t, x.h, "PATCH", "/api/server/settings", testToken, `{"auditLog":false}`)
	off := time.Now()
	answered.Store(true)
	if rec.Code != http.StatusOK {
		close(stop)
		wg.Wait()
		t.Fatalf("off: %d %s", rec.Code, rec.Body)
	}
	waitLoad("three requests by each visitor after the answer", func() bool {
		for i := range after {
			if after[i].Load() < 3 {
				return false
			}
		}
		return true
	})
	close(stop)
	wg.Wait()
	select {
	case f := <-failures:
		t.Fatal(f)
	default:
	}
	l.Close()

	s, err := auditlog.OpenExisting(x.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var got []auditlog.Entry
	for f := (auditlog.Filter{}); ; {
		page, next, err := s.Query(f)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, page...)
		if next == 0 {
			break
		}
		f.Before = next
	}
	slices.Reverse(got)
	viewed := 0
	for _, e := range got {
		if e.At.After(off) {
			t.Errorf("entry %d (%s) stamped %s, after the answer at %s", e.Seq, e.Action, e.At.Format(time.RFC3339Nano),
				off.Format(time.RFC3339Nano))
		}
		if e.Action == auditlog.ActFileViewed {
			viewed++
		}
	}
	if viewed == 0 {
		t.Fatal("no file-viewed entry: the load was never recorded")
	}
	if n := countActions(got, auditlog.ActAuditOff); n != 1 {
		t.Errorf("%d audit-off entries, want 1", n)
	}
	if last := got[len(got)-1]; last.Action != auditlog.ActAuditOff {
		t.Errorf("last entry %+v, want audit-off", last)
	}
	t.Logf("%d entries, %d file-viewed, %d requests", len(got), viewed, addresses.Load())
}
