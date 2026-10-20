package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"runtime/debug"

	"hyperdrop/server/internal/shareid"
)

// statusRecorder captures the status and the error code writeRefusal put in
// the body, so a refusal is logged with what the client saw.
type statusRecorder struct {
	http.ResponseWriter
	status int
	code   string
	wrote  bool
}

func (s *statusRecorder) WriteHeader(c int) {
	if !s.wrote {
		s.status, s.wrote = c, true
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wrote {
		s.status, s.wrote = http.StatusOK, true
	}
	if s.status >= 400 && s.code == "" {
		var body struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(b, &body) == nil {
			s.code = body.Code
		}
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// ReadFrom hands a successful body to the real writer's own ReadFrom, which
// is what lets http.ServeContent send a file with sendfile: io.Copy into a
// wrapper without one falls back to a buffered copy. A refusal's body still
// goes through Write, where its error code is read.
func (s *statusRecorder) ReadFrom(src io.Reader) (int64, error) {
	if !s.wrote {
		s.status, s.wrote = http.StatusOK, true
	}
	if s.status >= 400 {
		return io.Copy(struct{ io.Writer }{s}, src)
	}
	return readFrom(s.ResponseWriter, src)
}

// readFrom copies src into w through w's own ReadFrom when it has one.
func readFrom(w io.Writer, src io.Reader) (int64, error) {
	if rf, ok := w.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(struct{ io.Writer }{w}, src)
}

// logResponses writes one log line per response of 400 or more, naming the
// route by its mux PATTERN and never by its path: a path carries a relpath,
// which is a file name a stranger uploaded or the owner shared, and the log
// is what an operator pastes to support. The share id is added only when it
// is well-formed, for the same reason.
func logResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status < 400 {
			return
		}
		// The mux sets Pattern and the path values on this same request.
		pattern := r.Pattern
		if pattern == "" {
			pattern = "(unmatched)"
		}
		line := fmt.Sprintf("http status=%d method=%s route=%s", rec.status, r.Method, pattern)
		if rec.code != "" {
			line += " code=" + rec.code
		}
		if id := r.PathValue("id"); id != "" && shareid.ValidID(id) {
			line += " share=" + id
		}
		log.Print(line)
	})
}

// recoverPanics turns a handler panic into a logged 500 rather than a
// dropped connection, so the log names what went wrong. http.ErrAbortHandler
// is net/http's own way of dropping a connection and is re-raised.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Printf("panic: %v method=%s\n%s", v, r.Method, debug.Stack())
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}
