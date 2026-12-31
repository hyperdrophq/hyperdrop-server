package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hyperdrop/core/links"
	"hyperdrop/core/mcpshare"
)

// The tools of the MCP endpoint (mcp.go): what an AI app with no disk and no
// window can do for its user. Each is a thin shell over this server's own
// routes, called in process (agentCall), and names match the tools of
// `hyperdrop mcp` where the meaning is the same.
//
// Three kinds of tool that program has are absent here on purpose. None
// takes a local path, since an AI app's cloud holds no file of the user's.
// None takes or answers a password or a code: there is no window to ask the
// person in, so a share's password is set in the HyperDrop app (removing
// one is allowed). And none administers the server or its accounts.

// agentRoutes are the routes a tool may call, as api.go registers them:
// agentCall refuses any other, and h.admin refuses an agent connection
// whatever the route.
var agentRoutes = map[string]bool{
	"POST /api/shares/delete":                      true,
	"POST /api/shares/edit":                        true,
	"POST /api/shares/{id}/folders":                true,
	"DELETE /api/shares/{id}/folders/{path...}":    true,
	"GET /api/people":                              true,
	"GET /api/shares/{id}/people":                  true,
	"POST /api/shares/{id}/people":                 true,
	"PATCH /api/shares/{id}/people/{kind}/{name}":  true,
	"DELETE /api/shares/{id}/people/{kind}/{name}": true,
	"POST /api/shares/{id}/owner":                  true,
	"GET /api/me":                                  true,
	"POST /api/shares":                             true,
	"GET /api/shares":                              true,
	"GET /api/shares/{id}":                         true,
	"PATCH /api/shares/{id}":                       true,
	"DELETE /api/shares/{id}":                      true,
	"GET /api/shares/{id}/text":                    true,
	"GET /api/shares/{id}/content":                 true,
	"GET /api/shares/{id}/content/{path...}":       true,
	"POST /api/shares/{id}/publishes":              true,
	"POST /api/shares/{id}/publishes/{pid}/commit": true,
	"DELETE /api/shares/{id}/publishes/{pid}":      true,
	"POST /api/shares/{id}/search":                 true,
	"PUT /api/shares/{id}/files/{path...}":         true,
	"DELETE /api/shares/{id}/files/{path...}":      true,
	"POST /api/shares/{id}/move":                   true,
	"POST /api/shares/{id}/duplicate":              true,
	"POST /api/shares/{id}/file-links":             true,
	"DELETE /api/shares/{id}/file-links/{slug}":    true,
	"GET /api/shared-with-me":                      true,
	"GET /api/sources":                             true,
	"GET /api/sources/browse":                      true,
}

const (
	// noteMaxBytes and pageMaxBytes bound what share_text publishes: a
	// note's limit in every app, and a page that fits one POST.
	noteMaxBytes = 1 << 20
	pageMaxBytes = 4 << 20
	// mcpSearchMaxShares bounds a file or Shared with me search, and
	// findFileMaxFetches how many of them it reads whole.
	mcpSearchMaxShares = 2000
	findFileMaxFetches = 20
)

type mcpTool struct {
	name, title, description string
	// readOnly and destructive are the hints an AI app decides its
	// confirmations by.
	readOnly, destructive bool
	schema                map[string]any
	run                   func(c *mcpCall, args []byte) (any, error)
}

func (t mcpTool) describe() map[string]any {
	return map[string]any{
		"name": t.name, "title": t.title, "description": t.description, "inputSchema": t.schema,
		"annotations": map[string]any{"title": t.title, "readOnlyHint": t.readOnly, "destructiveHint": t.destructive},
	}
}

// Input schema pieces.
func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}
func str(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func num(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }
func flag(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
func strs(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

const (
	descExpires = "How long until the share expires: 30m, 12h, 2d, 3w, 6mo, 1y, or never"
	descOpens   = "At most one of entry, files, direct and media says what the link opens"
)

// toolArgs decodes a tool's arguments strictly, so a model that invents an
// argument is told, not obeyed in part.
func toolArgs(args []byte, into any) error {
	if err := decodeRequest(args, into); err != nil {
		return errors.New("arguments: " + badJSONMessage(err))
	}
	return nil
}

// apiShare is the part of a share row the tools read.
type apiShare struct {
	Pending []pendingOut `json:"pending"`
	Linked  map[string]struct {
		Fixed  bool `json:"fixed"`
		Hidden int  `json:"hidden"`
	} `json:"linked"`
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Entry         string     `json:"entry"`
	CreatedAt     *time.Time `json:"createdAt"`
	ModifiedAt    *time.Time `json:"modifiedAt"`
	ExpiresAt     *time.Time `json:"expiresAt"`
	HasPassword   bool       `json:"hasPassword"`
	Media         bool       `json:"media"`
	Listing       bool       `json:"listing"`
	LinksOff      bool       `json:"linksOff"`
	Copying       bool       `json:"copying"`
	Inbox         bool       `json:"receive"`
	Text          bool       `json:"text"`
	Note          string     `json:"note"`
	Closed        bool       `json:"closed"`
	MaxBytes      int64      `json:"maxBytes"`
	MaxFiles      int        `json:"maxFiles"`
	Sources       []string   `json:"sources"`
	SourceMissing bool       `json:"sourceMissing"`
	Notify        *bool      `json:"notify"`
	SeenAt        *time.Time `json:"seenAt"`
	PinnedAt      *time.Time `json:"pinnedAt"`
	Files         []apiFile  `json:"files"`
	Folders       []string   `json:"folders"`
	FileCount     int        `json:"fileCount"`
	Truncated     bool       `json:"filesTruncated"`
	TotalSize     int64      `json:"totalSize"`
	Visitors      *int       `json:"visitors"`
	Owner         string     `json:"owner"`
	Rights        *struct {
		Add   bool `json:"add"`
		Edit  bool `json:"edit"`
		Share bool `json:"share"`
	} `json:"rights"`
	GrantedAt *time.Time `json:"grantedAt"`
	GrantedBy string     `json:"grantedBy"`
}

type apiFile struct {
	SHA256     string     `json:"sha256"`
	Path       string     `json:"path"`
	Size       int64      `json:"size"`
	Slug       string     `json:"slug"`
	Pending    bool       `json:"pending"`
	Linked     bool       `json:"linked"`
	FileKey    string     `json:"fileKey"`
	UploadedBy string     `json:"uploadedBy"`
	AddedAt    *time.Time `json:"committedAt"`
}

// call runs one route and decodes its JSON answer into out (nil reads
// none). A refusal comes back as the route worded it, with its code, which
// is what the model is shown.
func (c *mcpCall) call(pattern, path string, query url.Values, in, out any) error {
	var body []byte
	contentType := ""
	if in != nil {
		body, contentType = toolJSON(in), "application/json"
	}
	status, answer, err := c.agentCall(pattern, path, query, http.Header{"Content-Type": {contentType}}, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return answerError(status, answer)
	}
	if out == nil || len(answer) == 0 {
		return nil
	}
	if err := decodeAnswer(answer, out); err != nil {
		return errors.New("the server's answer could not be read")
	}
	return nil
}

// answerError words a refused call for the model.
func answerError(status int, answer []byte) error {
	var e struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	_ = decodeAnswer(answer, &e)
	switch {
	case e.Error != "" && e.Code != "":
		return fmt.Errorf("%s (%s)", e.Error, e.Code)
	case e.Error != "":
		return errors.New(e.Error)
	}
	return fmt.Errorf("the server refused the request (status %d)", status)
}

func sharePath(id string, rest ...string) string {
	p := "/api/shares/" + url.PathEscape(id)
	for _, r := range rest {
		p += "/" + r
	}
	return p
}

// escapeRel escapes a relpath for a URL path, segment by segment.
func escapeRel(rel string) string {
	segs := strings.Split(rel, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func (c *mcpCall) base() string { return c.h.agentIssuer(c.r) }

// Keep presentation advice on individual results, out of bulk lists and inboxes.
func (c *mcpCall) shareResult(s apiShare) map[string]any {
	return withPresentation(c.shareRow(s, false, 0, ""), s)
}

func withPresentation(row map[string]any, s apiShare) map[string]any {
	if s.Inbox || s.SourceMissing {
		return row
	}
	var p mcpshare.Presentation
	if s.Truncated || s.FileCount != len(s.Files) {
		p = mcpshare.Describe(s.Entry, s.Listing, s.Media, s.FileCount, "")
	} else {
		p = mcpshare.DescribeManifest(s.Entry, s.Listing, s.Media, s.Files, func(f apiFile) string {
			return relPath(f.Path)
		})
	}
	row["opens"] = p.Opens
	row["download_kind"] = p.DownloadKind
	row["playback_verified"] = p.PlaybackVerified
	if len(p.Advisories) > 0 {
		row["advisories"] = p.Advisories
		row["view_note"] = p.ViewNote
	}
	return row
}

// shareRow is a share as a tool answers it. files says whether its files
// are listed, at most limit of them under prefix.
func (c *mcpCall) shareRow(s apiShare, files bool, limit int, prefix string) map[string]any {
	row := map[string]any{"id": s.ID, "name": s.Name, "file_count": s.FileCount, "total_size": s.TotalSize}
	put := func(k string, t *time.Time) {
		if t != nil {
			row[k] = t.UTC().Format(time.RFC3339)
		}
	}
	put("created_at", s.CreatedAt)
	put("modified_at", s.ModifiedAt)
	if s.Inbox {
		row["receive_inbox"] = true
		row["upload_url"] = c.base() + "/receive/" + url.PathEscape(s.ID)
		row["closed"] = s.Closed
		if s.Note != "" {
			row["note"] = s.Note
		}
		if s.MaxBytes > 0 {
			row["max_bytes"] = s.MaxBytes
		}
		if s.MaxFiles > 0 {
			row["max_files"] = s.MaxFiles
		}
		if s.Notify != nil {
			row["notify"] = *s.Notify
		}
		put("seen_at", s.SeenAt)
	} else {
		var slugs []string
		if s.FileCount == 1 && len(s.Files) == 1 {
			slugs = []string{s.Files[0].Slug}
		}
		l := links.For(c.base(), s.ID, slugs)
		row["view_url"], row["download_url"] = l.View, l.Download
		row["opens"] = mcpshare.Opens(s.Entry, s.Listing, s.Media, s.FileCount)
		row["links_enabled"] = !s.LinksOff
		if s.Entry != "" {
			row["entry"] = s.Entry
		}
		if s.Text {
			row["text"] = true
		}
		if s.Copying {
			row["copying"] = true
		}
		if len(s.Sources) > 0 {
			row["server_folders"] = s.Sources
			if len(s.Linked) > 0 {
				row["linked"] = s.Linked
			}
		}
		if s.SourceMissing {
			row["source_missing"] = true
		}
		put("expires_at", s.ExpiresAt)
		if len(s.Pending) > 0 {
			pending := []map[string]any{}
			for _, change := range s.Pending {
				pending = append(pending, map[string]any{"kind": change.Kind, "apply_at": change.ApplyAt, "clear": change.Clear})
			}
			row["pending"] = pending
		}
	}
	if s.Rights != nil {
		row["owner"] = s.Owner
		row["rights"] = map[string]bool{"add": s.Rights.Add, "edit": s.Rights.Edit, "share": s.Rights.Share}
		if s.GrantedBy != "" {
			row["shared_by"] = s.GrantedBy
		}
		put("granted_at", s.GrantedAt)
	} else {
		row["has_password"] = s.HasPassword
		if !s.Inbox {
			row["pinned"] = s.PinnedAt != nil
		}
		if s.Visitors != nil {
			row["visitors"] = *s.Visitors
		}
	}
	if !files {
		return row
	}
	out := make([]map[string]any, 0, min(len(s.Files), limit))
	matched := 0
	for _, f := range s.Files {
		if prefix != "" && f.Path != prefix && !strings.HasPrefix(f.Path, prefix+"/") {
			continue
		}
		matched++
		if len(out) >= limit {
			continue
		}
		out = append(out, c.fileRow(f))
	}
	row["files"] = out
	if prefix != "" {
		row["matched_files"] = matched
	}
	if matched > len(out) || s.Truncated {
		row["files_truncated"] = true
	}
	if len(s.Folders) > 0 {
		row["folders"] = s.Folders
	}
	return row
}

func (c *mcpCall) fileRow(f apiFile) map[string]any {
	row := map[string]any{"path": f.Path, "size": f.Size, "slug": f.Slug}
	if f.Pending {
		row["pending"] = true
	}
	if f.Linked {
		row["linked"] = true
	}
	if f.UploadedBy != "" {
		row["uploaded_by"] = f.UploadedBy
	}
	if f.FileKey != "" {
		l := links.ForFile(c.base(), f.FileKey)
		row["view_url"], row["download_url"] = l.View, l.Download
	}
	return row
}

// spanSeconds reads a tool's duration: a count and a unit (s, m, h, d, w,
// mo, y). "never" and "" are 0.
func spanSeconds(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "never" {
		return 0, nil
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	units := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "mo": 30 * 86400, "y": 365 * 86400}
	unit, ok := units[s[i:]]
	if err != nil || !ok || n <= 0 || n > 100*365*86400/unit {
		return 0, errors.New("a duration is a number and a unit, such as 30m, 12h, 2d, 3w, 6mo or 1y, or never")
	}
	return n * unit, nil
}

// noteFileName names the one file of a note from the share's name: its
// letters and digits in lower case, every run of anything else one hyphen,
// at most 60 characters, "text" when nothing is left. It is
// core/sharename's rule, which the server cannot import;
// notefilename_monorepo_test.go holds the two to one list of cases.
func noteFileName(name, ext string) string {
	var b strings.Builder
	pendingHyphen := false
	runes := 0
	for _, r := range strings.ToLower(relPath(name)) {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			pendingHyphen = b.Len() > 0
			continue
		}
		if runes >= 60 {
			break
		}
		if pendingHyphen {
			b.WriteRune('-')
			runes++
			pendingHyphen = false
		}
		b.WriteRune(r)
		runes++
	}
	stem := strings.Trim(b.String(), "-")
	if stem == "" {
		stem = "text"
	}
	return stem + ext
}

// opensFields are the three wire fields that say what a link opens, always
// sent together, from at most one of a tool's four arguments.
func opensFields(entry string, files, direct, media bool) (map[string]any, error) {
	n := 0
	for _, set := range []bool{entry != "", files, direct, media} {
		if set {
			n++
		}
	}
	switch {
	case n > 1:
		return nil, errors.New("entry, files, direct and media are one choice: name at most one")
	case n == 0:
		return nil, nil
	}
	return map[string]any{"entry": entry, "listing": files, "media": media}, nil
}

func clampInt(v, def, max int) int {
	if v <= 0 {
		return def
	}
	return min(v, max)
}

// getShare reads one share whole.
func (c *mcpCall) getShare(id string) (apiShare, error) {
	var s apiShare
	err := c.call("GET /api/shares/{id}", sharePath(id), nil, nil, &s)
	return s, err
}

// Each edit needs its own session. A repeated session with the same size
// is a retry of the previous commit, even if the words have changed.
func (c *mcpCall) putContent(id, file string, data []byte) error {
	return c.putContentIn(id, file, data, nil)
}

// putContentIn is putContent with a query, which names the publish the
// upload is staged into or the version it replaces.
func (c *mcpCall) putContentIn(id, file string, data []byte, query url.Values) error {
	size := strconv.Itoa(len(data))
	status, answer, err := c.agentCall("PUT /api/shares/{id}/files/{path...}", sharePath(id, "files", escapeRel(file)), query,
		http.Header{"Upload-Session": {"mcp-" + randomURLToken(16)}, "Upload-Range": {"0-" + size}, "Upload-Total": {size},
			"Content-Type": {"application/octet-stream"}}, data)
	if err == nil && status != http.StatusCreated {
		return answerError(status, answer)
	}
	return err
}

// The shared list takes a cursor, not a search term or offset. Count
// matching rows before slicing, with the same scan budget as find_file.
func (c *mcpCall) sharedList(filter string, offset, limit int) (any, error) {
	needle := strings.ToLower(strings.TrimSpace(filter))
	link, linked := links.ParseShareLink(filter)
	rows := make([]map[string]any, 0, limit)
	q := url.Values{"limit": {"100"}}
	matched := 0
	for scanned := 0; scanned < mcpSearchMaxShares; scanned += 100 {
		var page struct {
			Shares []apiShare `json:"shares"`
			Next   string     `json:"nextCursor"`
		}
		if err := c.call("GET /api/shared-with-me", "/api/shared-with-me", q, nil, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Shares {
			if linked && s.ID != link.ID || !linked && !strings.Contains(strings.ToLower(s.Name), needle) {
				continue
			}
			if matched >= offset && len(rows) < limit {
				rows = append(rows, c.shareRow(s, false, 0, ""))
			}
			matched++
		}
		if page.Next == "" || len(rows) == limit {
			return map[string]any{"shared_with_me": rows, "offset": offset, "truncated": page.Next != "" || matched-offset > limit}, nil
		}
		q.Set("after", page.Next)
	}
	return map[string]any{"shared_with_me": rows, "offset": offset, "truncated": true}, nil
}

var mcpTools = slices.Concat(shareTools, fileTools())

// mcpToolNames are the names of mcpTools, for server_status, which is one.
var mcpToolNames []string

func init() {
	for _, t := range mcpTools {
		mcpToolNames = append(mcpToolNames, t.name)
	}
}

// missingTool is what a person does when their AI app lacks a tool of
// mcpToolNames: the app keeps the list it read when it connected.
const missingTool = "This AI app holds an older list of the server's tools. Refresh the list in its connector settings, then start a new chat. " +
	"In Claude: Customize, Connectors, HyperDrop, Refresh tools list in the three-dot menu."

var shareTools = []mcpTool{
	replaceContentTool(),
	findPeopleTool(), showPeopleTool(), grantTool(), changePersonTool(), removePeopleTool(), changeOwnerTool(),
	editPageTool(), folderTool(false), folderTool(true), batchTool(false), batchTool(true), addSourcesTool(), editSourceTool(),
	{
		name: "server_status", title: "Server status", readOnly: true,
		description: "Who is signed in and on which HyperDrop server: the account, its role, how much it stores and its quota. tools names every tool this server has: if you lack one, tell the user what if_a_tool_is_missing says.",
		schema:      obj(map[string]any{}),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct{}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			var me struct {
				Username   string `json:"username"`
				Role       string `json:"role"`
				QuotaBytes int64  `json:"quotaBytes"`
				UsedBytes  int64  `json:"usedBytes"`
				ShareCount int    `json:"shareCount"`
			}
			if err := c.call("GET /api/me", "/api/me", nil, nil, &me); err != nil {
				return nil, err
			}
			out := map[string]any{"version": c.h.version, "base_url": c.base(), "username": me.Username, "role": me.Role,
				"used_bytes": me.UsedBytes, "share_count": me.ShareCount, "tools": mcpToolNames, "if_a_tool_is_missing": missingTool}
			if me.QuotaBytes > 0 {
				out["quota_bytes"] = me.QuotaBytes
			}
			return out, nil
		},
	},
	{
		name: "share_text", title: "Share text or a page",
		description: "Publish text as a share and get its link: a plain note, or with html a whole HTML document served as a page. " +
			"For a site already on the server use share_server_folder with entry. Avoid base64 video and remote resources. " + mcpshare.Preview +
			"Give the user the view_url. Use with for named recipients and links_enabled:false for private sharing. A password cannot be set here: the user sets one in the HyperDrop app.",
		schema: obj(map[string]any{
			"with": peopleSchema(true), "notify": flag("Notify new recipients, default true"),
			"text":          str("The note's text, or with html the whole HTML document"),
			"name":          str("The share's name, shown as its title"),
			"html":          flag("The text is a complete standalone HTML document for a browser"),
			"expires":       str(descExpires),
			"links_enabled": flag("false creates the share with its public links off; default true"),
		}, "text", "name"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				With         []mcpWith `json:"with"`
				Notify       *bool     `json:"notify"`
				Text         string    `json:"text"`
				Name         string    `json:"name"`
				HTML         bool      `json:"html"`
				Expires      string    `json:"expires"`
				LinksEnabled *bool     `json:"links_enabled"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			limit, ext := noteMaxBytes, ".txt"
			if in.HTML {
				limit, ext = pageMaxBytes, ".html"
			}
			switch {
			case strings.TrimSpace(in.Text) == "":
				return nil, errors.New("the text is empty")
			case !utf8.ValidString(in.Text):
				return nil, errors.New("the text is not valid UTF-8")
			case len(in.Text) > limit:
				return nil, fmt.Errorf("the text is over %d MB: share the file from the HyperDrop app instead", limit>>20)
			case strings.TrimSpace(in.Name) == "":
				return nil, errors.New("name the share")
			}
			secs, err := spanSeconds(in.Expires)
			if err != nil {
				return nil, err
			}
			create := map[string]any{"name": in.Name, "reserveBytes": len(in.Text)}
			if !in.HTML {
				create["text"] = true
			}
			if secs > 0 {
				create["expiresInSeconds"] = secs
			}
			if in.LinksEnabled != nil && !*in.LinksEnabled {
				create["linksOff"] = true
			}
			grants, err := c.grants(in.With)
			if err != nil {
				return nil, err
			}
			var s apiShare
			if err := c.call("POST /api/shares", "/api/shares", nil, create, &s); err != nil {
				return nil, err
			}
			file := noteFileName(s.Name, ext)
			if err := c.putContent(s.ID, file, []byte(in.Text)); err != nil {
				// A share with no text in it is nothing the user asked for.
				_ = c.call("DELETE /api/shares/{id}", sharePath(s.ID), nil, nil, nil)
				return nil, err
			}
			if s, err = c.getShare(s.ID); err != nil {
				return nil, err
			}
			row := c.shareCreated(s, grants, in.Notify)
			row["file"] = file
			return row, nil
		},
	},
	{
		name: "read_text", title: "Read a note", readOnly: true,
		description: "Read the text of a text share (a note), up to 256 KB. For any other file use read_file.",
		schema:      obj(map[string]any{"id": str("The share's id")}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID string `json:"id"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			var out struct {
				Name string `json:"name"`
				Text string `json:"text"`
			}
			if err := c.call("GET /api/shares/{id}/text", sharePath(in.ID, "text"), nil, nil, &out); err != nil {
				return nil, err
			}
			return map[string]any{"id": in.ID, "file": out.Name, "text": out.Text, "sha256": sha256Hex([]byte(out.Text))}, nil
		},
	},
	{
		name: "edit_text", title: "Edit a note", destructive: true,
		description: "Replace a plain note's entire text in place (up to 256 KiB). Read it with read_text first and send its sha256 as base_sha256: a note changed since is refused, so nobody's change is lost. Keeps existing links and access settings. For a new note use share_text.",
		schema:      obj(map[string]any{"id": str("The share's id"), "text": str("The complete new text of the note"), "base_sha256": str(mcpshare.BaseSHA256), "overwrite": flag(mcpshare.Overwrite)}, "id", "text"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID        string  `json:"id"`
				Text      string  `json:"text"`
				Base      *string `json:"base_sha256"`
				Overwrite bool    `json:"overwrite"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.Text) == "" || int64(len(in.Text)) > textReadMaxBytes {
				return nil, errors.New("provide the note id and non-empty text of at most 256 KiB")
			}
			base, err := mcpshare.ReplacedVersion(in.Base, in.Overwrite)
			if err != nil {
				return nil, err
			}
			// This route enforces the note kind, upload state, size and UTF-8.
			// Never accept a caller-supplied file path or replace an entire share.
			var note struct {
				Name string `json:"name"`
			}
			if err := c.call("GET /api/shares/{id}/text", sharePath(in.ID, "text"), nil, nil, &note); err != nil {
				return nil, err
			}
			return c.replaceContent(in.ID, note.Name, []byte(in.Text), base)
		},
	},
	{
		name: "list_shares", title: "List shares", readOnly: true,
		description: "The user's shares, newest first, each with its links. name_filter matches part of a share's name, or a share's link. " +
			"shared_with_me lists shares other people shared with the user (searches up to 2,000 shares, truncated if more may exist).",
		schema: obj(map[string]any{
			"limit":          num("How many to answer, 50 by default, 200 at most"),
			"offset":         num("How many to skip"),
			"name_filter":    str("Part of a share's name, or a share's link"),
			"shared_with_me": flag("List the shares other people shared with the user"),
		}),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				Limit        int    `json:"limit"`
				Offset       int    `json:"offset"`
				NameFilter   string `json:"name_filter"`
				SharedWithMe bool   `json:"shared_with_me"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			limit := clampInt(in.Limit, 50, 200)
			var page struct {
				Shares []apiShare `json:"shares"`
				Total  int        `json:"total"`
			}
			if in.SharedWithMe {
				return c.sharedList(in.NameFilter, max(in.Offset, 0), limit)
			}
			q := url.Values{"limit": {strconv.Itoa(limit)}}
			if in.Offset > 0 {
				q.Set("offset", strconv.Itoa(in.Offset))
			}
			if in.NameFilter != "" {
				q.Set("q", in.NameFilter)
			}
			if err := c.call("GET /api/shares", "/api/shares", q, nil, &page); err != nil {
				return nil, err
			}
			rows := make([]map[string]any, 0, len(page.Shares))
			for _, s := range page.Shares {
				rows = append(rows, c.shareRow(s, false, 0, ""))
			}
			return map[string]any{"shares": rows, "total": page.Total, "offset": in.Offset}, nil
		},
	},
	{
		name: "show_share", title: "Show a share", readOnly: true,
		description: "One share or Receive Inbox with its files. path_prefix lists one folder of it.",
		schema: obj(map[string]any{
			"id":          str("The share's id"),
			"file_limit":  num("How many files to list, 200 by default, 1000 at most"),
			"path_prefix": str("List only the files in this folder of the share"),
		}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID         string `json:"id"`
				FileLimit  int    `json:"file_limit"`
				PathPrefix string `json:"path_prefix"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			s, err := c.getShare(in.ID)
			if err != nil {
				return nil, err
			}
			row := c.shareRow(s, true, clampInt(in.FileLimit, 200, 1000), strings.Trim(relPath(in.PathPrefix), "/"))
			return withPresentation(row, s), nil
		},
	},
	{
		name: "find_file", title: "Find a file", readOnly: true,
		description: "Find the user's shares that hold a file, by words of its name in any order, share link or direct file link. Answers each share with the files that matched; " +
			"searched says how many shares were read and truncated that there may be more.",
		schema: obj(map[string]any{
			"file_name": str("Words or parts of a file name or path, all of which it holds, or a share or file URL"),
			"limit":     num("How many shares to answer, 20 by default, 100 at most"),
		}, "file_name"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				FileName string `json:"file_name"`
				Limit    int    `json:"limit"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			named := mcpshare.FileNames(in.FileName, relPath)
			if named == nil {
				return nil, errors.New("name the file to find")
			}
			limit := clampInt(in.Limit, 20, 100)
			found := []map[string]any{}
			link, linked := links.ParseShareLink(in.FileName)
			searched, fetches, truncated := 0, 0, false
			for offset := 0; offset < mcpSearchMaxShares && len(found) < limit; {
				var page struct {
					Shares []apiShare `json:"shares"`
					Total  int        `json:"total"`
				}
				q := url.Values{"limit": {"200"}, "offset": {strconv.Itoa(offset)}}
				if linked {
					q.Set("q", in.FileName)
					q.Set("limit", "1")
				}
				if err := c.call("GET /api/shares", "/api/shares", q, nil, &page); err != nil {
					return nil, err
				}
				if len(page.Shares) == 0 {
					break
				}
				for _, s := range page.Shares {
					searched++
					if linked && link.ID != "" && s.ID != link.ID {
						continue
					}
					if s.Truncated {
						// The listing shows a window of a large share's
						// files; such a share is read whole, a bounded number
						// of times.
						if fetches >= findFileMaxFetches {
							truncated = true
						} else if whole, err := c.getShare(s.ID); err == nil {
							fetches++
							s = whole
						}
					}
					var files, scattered []map[string]any
					for _, f := range s.Files {
						matches, phrase := named(f.Path)
						if linked {
							matches, phrase = link.FileKey == "" || link.FileKey == f.FileKey, true
						}
						switch {
						case matches && phrase:
							files = append(files, c.fileRow(f))
						case matches:
							scattered = append(scattered, c.fileRow(f))
						}
					}
					files = append(files, scattered...)
					if len(files) == 0 && (!linked || link.FileKey != "") {
						continue
					}
					if len(files) > 50 {
						files, truncated = files[:50], true
					}
					l := links.For(c.base(), s.ID, nil)
					found = append(found, map[string]any{"share_id": s.ID, "share_name": s.Name, "view_url": l.View, "files": files})
					if len(found) >= limit {
						truncated = truncated || searched < page.Total
						break
					}
				}
				if linked {
					break
				}
				offset += len(page.Shares)
				if offset >= page.Total {
					break
				}
				if offset >= mcpSearchMaxShares {
					truncated = true
				}
			}
			return map[string]any{"shares": found, "searched": searched, "truncated": truncated}, nil
		},
	},
	{
		name: "edit_share", title: "Edit a share", destructive: true,
		description: "Change a share: rename it, set or remove its expiry, remove its password, pin it, turn its public links off or on, " +
			"or schedule expiry or password removal, cancel pending changes, or choose what its link opens. " + descOpens + ". A password is set in the HyperDrop app, not here.",
		schema: obj(map[string]any{
			"id":              str("The share's id"),
			"name":            str("A new name"),
			"expires":         str(descExpires),
			"remove_expires":  flag("Remove the expiry"),
			"remove_password": flag("Remove the password"),
			"apply_in":        str("Delay expiry or password removal, e.g. 30m or 2d. Other changes apply immediately."),
			"cancel":          str("Cancel a pending change: expiry, password or all"),
			"pin":             flag("Pin the share"),
			"unpin":           flag("Unpin the share"),
			"links_enabled":   flag("false turns the public links off, true back on"),
			"entry":           str("A page inside the share the link opens, such as index.html"),
			"files":           flag("The link opens the file listing"),
			"direct":          flag("The link opens the share's one file itself"),
			"media":           flag("The link opens a gallery of the share's pictures and videos"),
		}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				mcpChanges
				ApplyIn string `json:"apply_in"`
				Cancel  string `json:"cancel"`
				Entry   string `json:"entry"`
				Files   bool   `json:"files"`
				Direct  bool   `json:"direct"`
				Media   bool   `json:"media"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			patch, err := opensFields(in.Entry, in.Files, in.Direct, in.Media)
			if err != nil {
				return nil, err
			}
			if patch == nil {
				patch = map[string]any{}
			}
			if in.Name != "" {
				patch["name"] = in.Name
			}
			if err := in.patch(patch); err != nil {
				return nil, err
			}
			if in.ApplyIn != "" {
				if patch["password"] == nil && patch["expiresInSeconds"] == nil {
					return nil, errors.New("apply_in requires an expiry change or password removal")
				}
				secs, err := spanSeconds(in.ApplyIn)
				if err != nil || secs == 0 {
					return nil, errors.New("apply_in needs a positive delay")
				}
				patch["applyInSeconds"] = secs
			}
			if in.Cancel != "" {
				patch["cancelPending"] = in.Cancel
			}
			if len(patch) == 0 {
				return nil, errors.New("name at least one change")
			}
			var s apiShare
			if err := c.call("PATCH /api/shares/{id}", sharePath(in.ID), nil, patch, &s); err != nil {
				return nil, err
			}
			return c.shareRow(s, false, 0, ""), nil
		},
	},
	{
		name: "delete_share", title: "Delete a share", destructive: true,
		description: "Delete a share or a Receive Inbox for good, with every file in it. Its links stop working. Ask the user first.",
		schema:      obj(map[string]any{"id": str("The share's id")}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID string `json:"id"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if err := c.call("DELETE /api/shares/{id}", sharePath(in.ID), nil, nil, nil); err != nil {
				return nil, err
			}
			return map[string]any{"deleted": in.ID}, nil
		},
	},
	{
		name: "duplicate_share", title: "Duplicate a share",
		description: "Copy a share into a new one with its own links. The copy's files may still be arriving when this answers (copying).",
		schema: obj(map[string]any{
			"id":            str("The share's id"),
			"name":          str("The copy's name; the server's \"<name> copy\" when omitted"),
			"links_enabled": flag("Whether the copy's public links are on; the original's state when omitted"),
		}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID           string `json:"id"`
				Name         string `json:"name"`
				LinksEnabled *bool  `json:"links_enabled"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			body := map[string]any{}
			if in.Name != "" {
				body["name"] = in.Name
			}
			if in.LinksEnabled != nil {
				body["linksOff"] = !*in.LinksEnabled
			}
			var s apiShare
			if err := c.call("POST /api/shares/{id}/duplicate", sharePath(in.ID, "duplicate"), nil, body, &s); err != nil {
				return nil, err
			}
			return c.shareResult(s), nil
		},
	},
	{
		name: "file_link", title: "Link to one file", destructive: true,
		description: "Make a link to one file inside a share, which shows that file alone and never names the share. Give paths or slugs from show_share. stop ends such links.",
		schema: obj(map[string]any{
			"share_id": str("The share's id"),
			"paths":    strs("The files' paths inside the share"),
			"slugs":    strs("Stable file identifiers from show_share"),
			"stop":     flag("Stop the files' links instead of making them"),
		}, "share_id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ShareID string   `json:"share_id"`
				Paths   []string `json:"paths"`
				Slugs   []string `json:"slugs"`
				Stop    bool     `json:"stop"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if len(in.Paths)+len(in.Slugs) == 0 || len(in.Paths)+len(in.Slugs) > 100 {
				return nil, errors.New("name one to 100 files")
			}
			s, err := c.getShare(in.ShareID)
			if err != nil {
				return nil, err
			}
			pathOf := map[string]string{}
			slugOf := make(map[string]string, len(s.Files))
			for _, f := range s.Files {
				slugOf[f.Path] = f.Slug
				pathOf[f.Slug] = f.Path
			}
			slugs := make([]string, 0, len(in.Paths))

			for _, p := range in.Paths {
				p = relPath(p)
				slug, ok := slugOf[p]
				if !ok {
					return nil, fmt.Errorf("the share holds no file %q", p)
				}
				if !slices.Contains(slugs, slug) {
					slugs = append(slugs, slug)
				}
			}
			for _, slug := range in.Slugs {
				if slug == "" || pathOf[slug] == "" {
					return nil, errors.New("unknown file slug")
				}
				if !slices.Contains(slugs, slug) {
					slugs = append(slugs, slug)
				}
			}
			if in.Stop {
				for _, slug := range slugs {
					if err := c.call("DELETE /api/shares/{id}/file-links/{slug}", sharePath(in.ShareID, "file-links", url.PathEscape(slug)), nil, nil, nil); err != nil {
						return nil, err
					}
				}
				paths := []string{}
				for _, slug := range slugs {
					paths = append(paths, pathOf[slug])
				}
				return map[string]any{"stopped": paths, "stopped_slugs": slugs}, nil
			}
			var minted struct {
				Links []struct {
					Slug    string `json:"slug"`
					FileKey string `json:"fileKey"`
				} `json:"links"`
			}
			if err := c.call("POST /api/shares/{id}/file-links", sharePath(in.ShareID, "file-links"), nil, map[string]any{"slugs": slugs}, &minted); err != nil {
				return nil, err
			}
			out := make([]map[string]any, 0, len(minted.Links))
			for _, m := range minted.Links {
				l := links.ForFile(c.base(), m.FileKey)
				out = append(out, map[string]any{"path": pathOf[m.Slug], "slug": m.Slug, "view_url": l.View, "download_url": l.Download})
			}
			return map[string]any{"links": out}, nil
		},
	},
	{
		name: "delete_file", title: "Delete a file", destructive: true,
		description: "Delete one file from a share for good. Its links stop working. Ask the user first.",
		schema:      obj(map[string]any{"id": str("The share's id"), "path": str("The file's path inside the share")}, "id", "path"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID   string `json:"id"`
				Path string `json:"path"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if strings.Trim(in.Path, "/") == "" {
				return nil, errors.New("name the file")
			}
			var s apiShare
			if err := c.call("DELETE /api/shares/{id}/files/{path...}", sharePath(in.ID, "files", escapeRel(strings.Trim(in.Path, "/"))), nil, nil, &s); err != nil {
				return nil, err
			}
			row := c.shareRow(s, false, 0, "")
			row["deleted_file"] = in.Path
			return row, nil
		},
	},
	{
		name: "move_file", title: "Move or rename a file",
		description: "Move or rename a file or a folder inside a share. Its links keep working.",
		schema: obj(map[string]any{
			"id":   str("The share's id"),
			"from": str("The current path inside the share"),
			"to":   str("The new path inside the share"),
		}, "id", "from", "to"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID   string `json:"id"`
				From string `json:"from"`
				To   string `json:"to"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			var s apiShare
			if err := c.call("POST /api/shares/{id}/move", sharePath(in.ID, "move"), nil, map[string]any{"from": in.From, "to": in.To}, &s); err != nil {
				return nil, err
			}
			row := c.shareRow(s, false, 0, "")
			row["from"], row["to"] = in.From, in.To
			return row, nil
		},
	},
	{
		name: "create_inbox", title: "Create a Receive Inbox",
		description: "Make a Receive Inbox: a page where other people upload files to the user. Give the user the upload_url to send them. " +
			"What arrives is never public; the user opens it in HyperDrop.",
		schema: obj(map[string]any{
			"name":      str("The inbox's name, shown to the people who upload"),
			"note":      str("A message shown on the upload page, 500 characters at most"),
			"max_bytes": num("The most bytes the inbox accepts in total"),
			"max_files": num("The most files the inbox accepts"),
		}, "name"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				Name     string `json:"name"`
				Note     string `json:"note"`
				MaxBytes int64  `json:"max_bytes"`
				MaxFiles int    `json:"max_files"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			body := map[string]any{"receive": true, "name": in.Name}
			if in.Note != "" {
				body["note"] = in.Note
			}
			if in.MaxBytes > 0 {
				body["maxBytes"] = in.MaxBytes
			}
			if in.MaxFiles > 0 {
				body["maxFiles"] = in.MaxFiles
			}
			var s apiShare
			if err := c.call("POST /api/shares", "/api/shares", nil, body, &s); err != nil {
				return nil, err
			}
			return c.shareRow(s, false, 0, ""), nil
		},
	},
	{
		name: "list_inboxes", title: "List Receive Inboxes", readOnly: true,
		description: "The user's Receive Inboxes, newest first, each with its upload_url and how much it has received. show_share lists an inbox's files.",
		schema: obj(map[string]any{
			"limit":  num("How many to answer, 50 by default, 200 at most"),
			"offset": num("How many to skip"),
		}),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				Limit  int `json:"limit"`
				Offset int `json:"offset"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			q := url.Values{"kind": {"receive"}, "limit": {strconv.Itoa(clampInt(in.Limit, 50, 200))}}
			if in.Offset > 0 {
				q.Set("offset", strconv.Itoa(in.Offset))
			}
			var page struct {
				Shares []apiShare `json:"shares"`
				Total  int        `json:"total"`
			}
			if err := c.call("GET /api/shares", "/api/shares", q, nil, &page); err != nil {
				return nil, err
			}
			rows := make([]map[string]any, 0, len(page.Shares))
			for _, s := range page.Shares {
				rows = append(rows, c.shareRow(s, false, 0, ""))
			}
			return map[string]any{"inboxes": rows, "total": page.Total, "offset": in.Offset}, nil
		},
	},
	{
		name: "edit_inbox", title: "Edit a Receive Inbox",
		description: "Change a Receive Inbox: its name or note, its limits, whether it notifies the user, or close and reopen it.",
		schema: obj(map[string]any{
			"id":        str("The inbox's id"),
			"name":      str("A new name"),
			"note":      map[string]any{"type": "string", "description": "A new message for the upload page; an empty string removes it"},
			"notify":    flag("Whether new uploads notify the user"),
			"mark_seen": flag("Mark everything received so far as seen"),
			"max_bytes": num("The most bytes it accepts in total; 0 removes the limit"),
			"max_files": num("The most files it accepts; 0 removes the limit"),
			"close":     flag("Stop accepting uploads"),
			"reopen":    flag("Accept uploads again"),
		}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID       string  `json:"id"`
				Name     string  `json:"name"`
				Note     *string `json:"note"`
				Notify   *bool   `json:"notify"`
				MarkSeen bool    `json:"mark_seen"`
				MaxBytes *int64  `json:"max_bytes"`
				MaxFiles *int    `json:"max_files"`
				Close    bool    `json:"close"`
				Reopen   bool    `json:"reopen"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if in.Close && in.Reopen {
				return nil, errors.New("close and reopen contradict each other")
			}
			patch := map[string]any{}
			if in.Name != "" {
				patch["name"] = in.Name
			}
			if in.Note != nil {
				patch["note"] = *in.Note
			}
			if in.Notify != nil {
				patch["notify"] = *in.Notify
			}
			if in.MarkSeen {
				patch["seenAt"] = time.Now().UTC().Format(time.RFC3339Nano)
			}
			if in.MaxBytes != nil {
				patch["maxBytes"] = *in.MaxBytes
			}
			if in.MaxFiles != nil {
				patch["maxFiles"] = *in.MaxFiles
			}
			if in.Close || in.Reopen {
				patch["closed"] = in.Close
			}
			if len(patch) == 0 {
				return nil, errors.New("name at least one change")
			}
			// The same route edits a share; this tool edits an inbox alone.
			if s, err := c.getShare(in.ID); err != nil {
				return nil, err
			} else if !s.Inbox {
				return nil, errors.New("that is a share, not a Receive Inbox: use edit_share")
			}
			var s apiShare
			if err := c.call("PATCH /api/shares/{id}", sharePath(in.ID), nil, patch, &s); err != nil {
				return nil, err
			}
			return c.shareRow(s, false, 0, ""), nil
		},
	},
	{
		name: "list_server_folders", title: "Browse server folders", readOnly: true,
		description: "The folders already on the server that the user may share without uploading. Without path: the top-level folders; with one: what is in it.",
		schema:      obj(map[string]any{"path": str("A folder to look into, as an earlier answer named it")}),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				Path string `json:"path"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			var out map[string]any
			if in.Path == "" {
				err := c.call("GET /api/sources", "/api/sources", nil, nil, &out)
				return out, err
			}
			err := c.call("GET /api/sources/browse", "/api/sources/browse", url.Values{"path": {in.Path}}, nil, &out)
			return out, err
		},
	},
	{
		name: "share_server_folder", title: "Share a server folder",
		description: "Share a folder or a file that is already on the server, live and without copying it. Use with to grant access to people or groups. " + mcpshare.Choice + mcpshare.ServerGallery + mcpshare.Preview + mcpshare.Links,
		schema: obj(map[string]any{
			"with": peopleSchema(true), "notify": flag("Notify new recipients, default true"),
			"server_path":   str("The folder or file, as list_server_folders names it"),
			"name":          str("The share's name; the folder's own name when omitted"),
			"expires":       str(descExpires),
			"links_enabled": flag("false creates the share with its public links off; default true"),
			"entry":         str("A page inside the folder the link opens, such as index.html"),
			"files":         flag("The link opens the file listing"),
			"media":         flag("Open a gallery. Unsupported media types are refused. No codec checks or conversion"),
		}, "server_path"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				With         []mcpWith `json:"with"`
				Notify       *bool     `json:"notify"`
				ServerPath   string    `json:"server_path"`
				Name         string    `json:"name"`
				Expires      string    `json:"expires"`
				LinksEnabled *bool     `json:"links_enabled"`
				Entry        string    `json:"entry"`
				Files        bool      `json:"files"`
				Media        bool      `json:"media"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			body, err := opensFields(in.Entry, in.Files, false, in.Media)
			if err != nil {
				return nil, err
			}
			if body == nil {
				body = map[string]any{}
			}
			secs, err := spanSeconds(in.Expires)
			if err != nil {
				return nil, err
			}
			body["source"] = in.ServerPath
			if in.Name != "" {
				body["name"] = in.Name
			}
			if secs > 0 {
				body["expiresInSeconds"] = secs
			}
			if in.LinksEnabled != nil && !*in.LinksEnabled {
				body["linksOff"] = true
			}
			grants, err := c.grants(in.With)
			if err != nil {
				return nil, err
			}
			var s apiShare
			if err := c.call("POST /api/shares", "/api/shares", nil, body, &s); err != nil {
				return nil, err
			}
			return c.shareCreated(s, grants, in.Notify), nil
		},
	},
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// publishConflict reports whether err is a write refused because the file
// is not the version it was to replace.
func publishConflict(err error) bool {
	return err != nil && strings.Contains(err.Error(), "(publish-conflict)")
}

// replaceContent replaces the whole of a stored file. With base set it does
// so only while the file is the version of that hash, decided in the
// transaction that writes the row; with "" it replaces whatever is there.
func (c *mcpCall) replaceContent(id, file string, data []byte, base string) (any, error) {
	var query url.Values
	if base != "" {
		query = url.Values{"base": {base}}
	}
	err := c.putContentIn(id, file, data, query)
	if publishConflict(err) {
		return nil, mcpshare.ErrStale
	}
	if err != nil {
		return nil, err
	}
	row := map[string]any{"id": id, "warning": "the file was replaced, but the share could not be read back: call show_share for its links"}
	if s, err := c.getShare(id); err == nil {
		row = c.shareResult(s)
	}
	row["file"], row["sha256"] = file, sha256Hex(data)
	return row, nil
}
