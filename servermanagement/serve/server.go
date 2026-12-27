// Package serve is the loopback HTTP server the wizard page talks to: one
// session token in the URL fragment, exchanged once for a cookie named for
// the server's port; screens
// pushed over server-sent events; actions posted back. Every state route
// needs the cookie, and a request whose Host, Origin or Sec-Fetch-Site is
// not this origin is refused before any handler runs.
package serve

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"hyperdrop/core/loopbackpeer"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"hyperdrop/servermanagement/flow"
)

// cookiePrefix starts every session cookie's name, which ends with the
// server's port: a browser's cookies are not isolated by port, so two
// loopback pages (two jobs, or a job and the wizard) each keep their own.
const cookiePrefix = "hdp_session_"

type Options struct {
	// IdleTimeout is how long the server tolerates no connected page before
	// calling OnIdle (once per idle stretch). Zero disables it.
	IdleTimeout time.Duration
	OnIdle      func()
	// Busy, when set, holds the idle rule off while it answers true: an
	// install keeps running with no page connected.
	Busy func() bool
}

type Server struct {
	assets  fs.FS
	current func() flow.Screen
	act     func(flow.Input)
	opts    Options

	mu       sync.Mutex
	token    string // the one-time token; "" once exchanged
	session  string // the cookie value, minted at the first exchange
	host     string // the bound host:port every request must name
	cookie   string // the session cookie's name, cookiePrefix and the port
	pages    map[chan flow.Screen]struct{}
	seen     bool // a page has connected at least once
	lastSeen time.Time
	idleSent bool
	ln       net.Listener
	srv      *http.Server
	closed   chan struct{}
}

func New(assets fs.FS, current func() flow.Screen, act func(flow.Input), opts Options) *Server {
	return &Server{assets: assets, current: current, act: act, opts: opts,
		pages: map[chan flow.Screen]struct{}{}, closed: make(chan struct{})}
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start binds a fresh loopback port and answers the URL the page opens.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	// On Linux and macOS only this user's programs are answered (loopbackpeer).
	ln = loopbackpeer.Listener(ln)
	s.mu.Lock()
	s.ln = ln
	s.host = ln.Addr().String()
	s.cookie = cookiePrefix + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	s.token = randomToken()
	s.lastSeen = time.Now()
	s.mu.Unlock()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.Handle("GET /static/", http.FileServerFS(s.assets))
	mux.HandleFunc("POST /session", s.openSession)
	mux.HandleFunc("GET /events", s.withSession(s.events))
	mux.HandleFunc("POST /act", s.withSession(s.actHandler))
	s.srv = &http.Server{Handler: s.guard(mux)}
	go s.srv.Serve(ln)
	if s.opts.IdleTimeout > 0 {
		go s.watchIdle()
	}
	return "http://" + s.host + "/#t=" + s.token, nil
}

// guard refuses any request that does not name this origin: Host must be
// the bound address, Origin (when sent) must equal it, and Sec-Fetch-Site
// (when sent) must be same-origin or none.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		host := s.host
		s.mu.Unlock()
		if r.Host != host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(s.assets, "index.html")
	if err != nil {
		http.Error(w, "no page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

// Reissue mints a fresh one-time token in place of any unexchanged one and
// answers the page URL carrying it. A session already open stays valid, and
// the new token opens that same session.
func (s *Server) Reissue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = randomToken()
	return "http://" + s.host + "/#t=" + s.token
}

// openSession exchanges the one-time token for the session cookie. Every
// exchange hands out the one session, so a reissued token opens a second
// window without closing the first.
func (s *Server) openSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	s.mu.Lock()
	ok := s.token != "" && subtle.ConstantTimeCompare([]byte(body.Token), []byte(s.token)) == 1
	if ok {
		s.token = ""
		if s.session == "" {
			s.session = randomToken()
		}
	}
	session, name := s.session, s.cookie
	s.mu.Unlock()
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) withSession(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		c, err := r.Cookie(s.cookie)
		ok := err == nil && s.session != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.session)) == 1
		s.mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

// events streams the current screen, then every pushed one, until the page
// goes away.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no streaming", http.StatusInternalServerError)
		return
	}
	// One slot per page: a Push that finds it full replaces the pending
	// screen, so the page always ends on the newest one.
	ch := make(chan flow.Screen, 1)
	s.mu.Lock()
	s.pages[ch] = struct{}{}
	s.seen = true
	s.lastSeen = time.Now()
	s.idleSent = false
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pages, ch)
		s.lastSeen = time.Now()
		s.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	write := func(sc flow.Screen) bool {
		data, _ := json.Marshal(sc)
		if _, err := w.Write(append(append([]byte("data: "), data...), '\n', '\n')); err != nil {
			return false
		}
		fl.Flush()
		return true
	}
	if !write(s.current()) {
		return
	}
	for {
		select {
		case sc := <-ch:
			if !write(sc) {
				return
			}
		case <-r.Context().Done():
			return
		case <-s.closed:
			// The last screen the flow pushed, its finished one, may still
			// be waiting in the slot: it goes out before the stream ends,
			// or the page reports a lost connection instead of the end.
			select {
			case sc := <-ch:
				write(sc)
			default:
			}
			return
		}
	}
}

// actHandler applies the posted action before answering, so a 204 response
// means the action has already run.
func (s *Server) actHandler(w http.ResponseWriter, r *http.Request) {
	var in flow.Input
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.act(in)
	w.WriteHeader(http.StatusNoContent)
}

// Push sends a screen to every connected page. A page that has not yet
// taken the previous screen gets this one in its place, since only the
// newest screen matters.
func (s *Server) Push(sc flow.Screen) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.pages {
		select {
		case <-ch:
		default:
		}
		ch <- sc
	}
}

// Seen reports whether a page has ever connected to the server.
func (s *Server) Seen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen
}

// Connected reports whether a page is connected now.
func (s *Server) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pages) > 0
}

func (s *Server) watchIdle() {
	t := time.NewTicker(s.opts.IdleTimeout / 4)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			busy := s.opts.Busy != nil && s.opts.Busy()
			s.mu.Lock()
			if busy {
				s.lastSeen = time.Now()
			}
			idle := !busy && len(s.pages) == 0 && time.Since(s.lastSeen) >= s.opts.IdleTimeout && !s.idleSent
			if idle {
				s.idleSent = true
			}
			s.mu.Unlock()
			if idle && s.opts.OnIdle != nil {
				s.opts.OnIdle()
			}
		}
	}
}

// Close ends the server. Every open stream writes the screen still pending
// for its page first; closeGrace bounds how long Close waits for that.
func (s *Server) Close() {
	s.mu.Lock()
	select {
	case <-s.closed:
		s.mu.Unlock()
		return
	default:
		close(s.closed)
	}
	srv, ln := s.srv, s.ln
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), closeGrace)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
	}
	if ln != nil {
		ln.Close()
	}
}

// closeGrace is how long Close lets the open streams write their pending
// screen before the connections are cut.
const closeGrace = 2 * time.Second
