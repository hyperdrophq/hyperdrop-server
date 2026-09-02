package api

import (
	"html/template"
	"log"
	"net/http"
)

// brandedNotFoundWriter upgrades a route handler's ordinary 404 into the
// same finished page as the public catch-all, while leaving every successful
// response byte-for-byte alone. It lives INSIDE compressText at registration
// time: a missing /share page may then be compressed normally, instead of a
// wrapper outside the mux accidentally labelling an uncompressed page gzip.
//
// Only human-facing public routes opt into this wrapper. The status poll,
// anonymous upload endpoint, API, thumbnails and preview assets keep their
// machine-readable or asset-shaped failures.
type brandedNotFoundWriter struct {
	h        *handler
	w        http.ResponseWriter
	r        *http.Request
	wrote    bool
	replaced bool
}

func (w *brandedNotFoundWriter) Header() http.Header { return w.w.Header() }

func (w *brandedNotFoundWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if code == http.StatusNotFound {
		w.replaced = true
		w.h.notFoundPage(w.w, w.r)
		return
	}
	w.w.WriteHeader(code)
}

func (w *brandedNotFoundWriter) Write(p []byte) (int, error) {
	if w.replaced {
		// net/http's http.NotFound writes "404 page not found" after setting
		// the status. Consume that stale body after replacing it.
		return len(p), nil
	}
	if !w.wrote {
		w.wrote = true
	}
	return w.w.Write(p)
}

// Unwrap lets http.ResponseController reach optional capabilities (notably
// Flush) on the real writer for successful streaming responses.
func (w *brandedNotFoundWriter) Unwrap() http.ResponseWriter { return w.w }

func (h *handler) brandedNotFound(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(&brandedNotFoundWriter{h: h, w: w, r: r}, r)
	}
}

// The public catch-all. It is deliberately self-contained: a missing path
// must not trigger more missing asset requests, and a custom-domain owner
// should get the same finished page as a free HyperDrop domain without any
// server-specific branding or information leaking into it.
var notFoundTmpl = template.Must(template.New("not-found").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Page not found — HyperDrop</title>
<style>
  :root {
    color-scheme: light dark;
    --ink: #1d1d1f;
    --muted: #6e6e73;
    --paper: #f7f7fa;
    --card: rgba(255, 255, 255, .82);
    --line: rgba(29, 29, 31, .09);
    --shadow: 0 26px 70px rgba(42, 35, 82, .14);
    --indigo: #6b52f2;
    --sky: #1cadf8;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --ink: #f5f5f7;
      --muted: #a1a1a8;
      --paper: #101012;
      --card: rgba(35, 35, 40, .82);
      --line: rgba(255, 255, 255, .09);
      --shadow: 0 28px 80px rgba(0, 0, 0, .42);
    }
  }
  * { box-sizing: border-box; }
  html, body { min-height: 100%; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 28px;
    color: var(--ink);
    background:
      radial-gradient(circle at 18% 12%, rgba(107, 82, 242, .14), transparent 34rem),
      radial-gradient(circle at 86% 88%, rgba(28, 173, 248, .12), transparent 32rem),
      var(--paper);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  main {
    width: min(100%, 560px);
    padding: clamp(34px, 7vw, 58px);
    text-align: center;
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 28px;
    box-shadow: var(--shadow);
    backdrop-filter: blur(22px) saturate(130%);
    -webkit-backdrop-filter: blur(22px) saturate(130%);
  }
  .mark {
    width: 54px;
    height: 54px;
    margin: 0 auto 30px;
    filter: drop-shadow(0 9px 18px rgba(83, 73, 211, .24));
  }
  .code {
    margin: 0 0 8px;
    font-size: clamp(68px, 17vw, 112px);
    font-weight: 750;
    line-height: .88;
    letter-spacing: -.075em;
    padding-right: .075em;
    color: transparent;
    background: linear-gradient(135deg, var(--indigo), var(--sky));
    background-clip: text;
    -webkit-background-clip: text;
  }
  h1 {
    margin: 24px 0 12px;
    font-size: clamp(25px, 5vw, 34px);
    line-height: 1.12;
    letter-spacing: -.035em;
  }
  p {
    max-width: 390px;
    margin: 0 auto;
    color: var(--muted);
    font-size: 16px;
    line-height: 1.55;
  }
  .hint {
    margin-top: 25px;
    padding-top: 22px;
    border-top: 1px solid var(--line);
    font-size: 13px;
    color: var(--muted);
  }
  .brand {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    margin-top: 18px;
    color: var(--muted);
    font-size: 12px;
  }
  .brand strong { color: var(--ink); font-weight: 650; }
  @media (max-width: 520px) {
    body { padding: 16px; }
    main { padding: 34px 24px; border-radius: 22px; }
    .mark { width: 46px; height: 46px; margin-bottom: 26px; }
  }
</style>
</head>
<body>
<main>
  <svg class="mark" viewBox="0 0 64 64" role="img" aria-label="HyperDrop">
    <defs><linearGradient id="mark-gradient" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6b52f2"/><stop offset="1" stop-color="#1cadf8"/></linearGradient></defs>
    <rect width="64" height="64" rx="15" fill="url(#mark-gradient)"/>
    <path d="M32 14 46 31h-8v15H26V31h-8z" fill="#fff"/>
  </svg>
  <div class="code" aria-hidden="true">404</div>
  <h1>This link isn’t here</h1>
  <p>It may have expired, been removed, or the address may be incomplete.</p>
  <div class="hint">Check the address, or ask the sender for a fresh link.</div>
  <div class="brand">Powered by <strong>HyperDrop</strong></div>
</main>
</body>
</html>`))

func (h *handler) notFoundPage(w http.ResponseWriter, r *http.Request) {
	noIndex(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method == http.MethodHead {
		return
	}
	if err := notFoundTmpl.Execute(w, nil); err != nil {
		log.Printf("404 page: %v", err)
	}
}
