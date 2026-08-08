// The secure-note page: a self-contained decrypt-in-browser view for
// kind:"note" shares. The server stores only an AES-256-GCM envelope
// (note.hdnote, uploaded by the client); the key rides in the URL fragment,
// which browsers never send to the server — zero-knowledge by construction.
package api

import (
	"html/template"
	"log"
	"net/http"

	"hyperdrop/server/internal/store"
)

var noteTmpl = template.Must(template.New("note").Parse(`<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — HyperDrop</title>
{{.OG}}
<style>
  :root {
    --ink: #1D1D1F; --paper: #FFFFFF; --muted: #6E6E73; --hairline: #E5E5EA;
    --indigo: #6B52F2; --sky: #1CADF8;
  }
  @media (prefers-color-scheme: dark) {
    :root { --ink: #F2F2F7; --paper: #161618; --hairline: #3A3A3C; }
  }
  * { box-sizing: border-box; }
  body {
    font-family: -apple-system, system-ui, "Segoe UI", sans-serif;
    max-width: 680px; margin: 0 auto; padding: 2.2rem 1.2rem 1rem;
    color: var(--ink); background: var(--paper);
  }
  header { display: flex; align-items: center; gap: .9rem; }
  h1 { font-size: 1.35rem; margin: 0; letter-spacing: -.01em; }
  .meta { color: var(--muted); font-size: .85rem; margin-top: .15rem; }
  .rule { height: 2px; border: 0; margin: 1.1rem 0 1.2rem;
          background: linear-gradient(90deg, var(--indigo), var(--sky)); border-radius: 1px; }
  pre#note {
    display: none; white-space: pre-wrap; overflow-wrap: anywhere;
    font-family: ui-monospace, Menlo, monospace; font-size: .95rem;
    line-height: 1.5; padding: 1rem 1.1rem; margin: 0;
    border: 1px solid var(--hairline); border-radius: 12px;
  }
  .status { color: var(--muted); padding: .4rem 0 .8rem; }
  .err { color: #d33; }
  button.copy {
    display: none; margin-top: .9rem; padding: .5rem 1rem; font-weight: 600;
    font-size: .9rem; color: #fff; border: 0; border-radius: 9px; cursor: pointer;
    background: linear-gradient(135deg, var(--indigo), var(--sky));
  }
  footer { margin-top: 2.5rem; padding: .9rem 0; border-top: 1px solid var(--hairline);
           display: flex; align-items: center; gap: .45rem;
           color: var(--muted); font-size: .8rem; }
  footer strong { color: var(--ink); }
</style>
</head>
<body>
<header>
<svg width="40" height="40" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g)"/><path d="M32 12 a10 10 0 0 1 10 10 v6 h2 a3 3 0 0 1 3 3 v17 a3 3 0 0 1 -3 3 H20 a3 3 0 0 1 -3 -3 V31 a3 3 0 0 1 3 -3 h2 v-6 a10 10 0 0 1 10 -10 Z m0 5 a5 5 0 0 0 -5 5 v6 h10 v-6 a5 5 0 0 0 -5 -5 Z" fill="#fff"/></svg>
<div>
  <h1>{{.Title}}</h1>
  <div class="meta">Encrypted note — decrypted in your browser, never on the server</div>
</div>
</header>
<hr class="rule">
<div class="status" id="status">Decrypting…</div>
<pre id="note"></pre>
<button class="copy" id="copy">Copy note</button>
<footer><svg width="14" height="14" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14" fill="#6B52F2"/><path d="M32 14 L46 31 H38 V46 H26 V31 H18 Z" fill="#fff"/></svg><span>Shared with <strong>HyperDrop</strong></span></footer>
<script>
(async () => {
  const status = document.getElementById('status');
  const fail = (msg) => { status.textContent = msg; status.classList.add('err'); };
  if (!window.isSecureContext || !crypto.subtle) {
    fail('This server is reachable only over plain HTTP, so the browser refuses to decrypt here. Open the link over HTTPS.');
    return;
  }
  const frag = location.hash.replace(/^#/, '');
  if (!frag) { fail('This link is missing its decryption key (the part after #). Ask the sender for the complete link.'); return; }
  let key;
  try {
    const b64 = frag.replace(/-/g, '+').replace(/_/g, '/');
    const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    if (raw.length !== 32) throw new Error('bad key length');
    key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  } catch { fail('The decryption key in this link is malformed.'); return; }
  let env;
  try {
    const res = await fetch({{.EnvelopeURL}}, {credentials: 'same-origin'});
    if (!res.ok) throw new Error(res.status);
    env = await res.json();
  } catch { fail('Could not load the encrypted note from the server.'); return; }
  if (env.v !== 1 || env.alg !== 'AES-256-GCM') { fail('Unsupported note format.'); return; }
  try {
    const b = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
    const pt = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b(env.nonce)}, key, b(env.ct));
    const text = new TextDecoder().decode(pt);
    status.style.display = 'none';
    const pre = document.getElementById('note');
    pre.textContent = text;
    pre.style.display = 'block';
    const btn = document.getElementById('copy');
    btn.style.display = 'inline-block';
    btn.onclick = async () => {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copied ✓';
      setTimeout(() => { btn.textContent = 'Copy note'; }, 1500);
    };
  } catch { fail('Decryption failed — the key does not match this note (or the data was tampered with).'); }
})();
</script>
</body>
</html>`))

// notePage renders the decrypt view for a note share. The envelope is the
// share's single file; a note share with no committed file yet 404s (the
// empty-share sweeper reclaims abandoned ones).
func (h *handler) notePage(w http.ResponseWriter, r *http.Request, sh store.Share) {
	if len(sh.Files) == 0 {
		http.NotFound(w, r)
		return
	}
	title := sh.Name
	if title == "" {
		title = "Secure note"
	}
	// The card says only "Secure note": the contents are zero-knowledge, but
	// the NAME is plaintext here — and a note is private by nature.
	data := map[string]any{
		"Title": title,
		// The page's OWN origin, not the file origin: /view is pinned to
		// file.<domain>, so a relative /view URL here is answered with a 308 to
		// another origin, and a fetch() that follows one needs CORS headers no
		// payload response carries. Every note failed to decrypt.
		"EnvelopeURL": "/share/" + sh.ID + "/note",
		"OG":          h.noteCard(r, sh.ID).tags(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	if err := noteTmpl.Execute(w, data); err != nil {
		log.Printf("note page: %v", err)
	}
}

// noteEnvelope serves a note's ciphertext to the page that decrypts it. It is
// the one place uploaded bytes are served from the APP origin, so it is
// pinned shut: note shares only, a forced JSON type over the global nosniff,
// and an attachment disposition — a navigation to it downloads a .json rather
// than rendering anything. fetch() ignores the disposition and reads it.
//
// The password gate is the same one /view answers to: a protected note keeps
// its password.
func (h *handler) noteEnvelope(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.visibleShare(r)
	if !ok || sh.Kind != "note" || len(sh.Files) == 0 {
		http.NotFound(w, r)
		return
	}
	if sh.PasswordHash != "" && !h.validAccess(r, sh.ID, sh.PasswordGen) {
		writeError(w, http.StatusUnauthorized, "password required")
		return
	}
	f := sh.Files[0]
	if f.Pending {
		writeError(w, http.StatusNotFound, "note not uploaded yet")
		return
	}
	noIndex(w)
	h.serveStoredFile(w, r, sh.ID, f.Path, "application/json; charset=utf-8", f.SHA256, false)
}
