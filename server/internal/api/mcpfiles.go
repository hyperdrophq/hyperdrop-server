package api

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"hyperdrop/core/mcpshare"
	"hyperdrop/server/internal/shareid"
)

// Experimental MCP Files extension. A capable client sends metadata, PUTs
// raw bytes on its authenticated MCP address, then repeats the call. The
// normal upload route is the only path from staging to a public file.
const (
	filesExtension     = "io.modelcontextprotocol/files"
	replaceContentName = "replace_file_content"
	uploadStateHeader  = "HyperDrop-Upload"
	maxReplacement     = 4 << 20
	maxFileMetadata    = 16 << 10
	uploadLifetime     = 2 * time.Minute
	maxStagedUploads   = 8
	maxAccountUploads  = 2
)

var (
	errUploadState      = errors.New("invalid, expired or consumed upload state")
	errUploadCapability = errors.New("this client must declare MCP Files upload support")
)

func invalidUploadState() *rpcFault {
	return fault(http.StatusBadRequest, rpcInvalidParams, errUploadState.Error())
}

func filesCapability() map[string]any {
	return map[string]any{filesExtension: map[string]any{"upload": struct{}{}}}
}

type mcpClientCapabilities struct {
	Extensions struct {
		Files struct {
			Upload   *struct{} `json:"upload"`
			Revision string    `json:"revision"`
		} `json:"io.modelcontextprotocol/files"`
	} `json:"extensions"`
}

func (c *mcpClientCapabilities) supportsFileUpload() bool {
	files := c.Extensions.Files
	return files.Upload != nil && files.Revision == ""
}

func replaceContentSchema(upload bool) map[string]any {
	props := map[string]any{
		"id":          str("Existing share id"),
		"path":        str("Exact path inside the share, from show_share"),
		"text":        str("Complete replacement text in UTF-8, up to 4 MiB"),
		"base_sha256": str(mcpshare.BaseSHA256),
		"overwrite":   flag(mcpshare.Overwrite),
	}
	if !upload {
		return obj(props, "id", "path", "text")
	}
	file := obj(map[string]any{
		"id":       map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"name":     str("Original file name, ignored for the destination"),
		"mimeType": str("Media type, or application/octet-stream"),
		"size":     map[string]any{"type": "integer", "minimum": 0, "maximum": maxReplacement},
		"digest":   obj(map[string]any{"algorithm": map[string]any{"const": "sha-256"}, "value": str("SHA-256 in unpadded base64url")}, "algorithm", "value"),
	}, "id", "mimeType", "size")
	file["x-mcp-file"] = map[string]any{"maxSize": maxReplacement}
	props["file"] = file
	schema := obj(props, "id", "path")
	schema["oneOf"] = []any{map[string]any{"required": []string{"text"}}, map[string]any{"required": []string{"file"}}}
	return schema
}

func replaceContentTool() mcpTool {
	return mcpTool{name: replaceContentName, title: "Replace one file's contents", destructive: true,
		description: "Replace the entire contents of an existing stored file (up to 4 MiB). Keep its name, links and sibling files. Supply literal text, or a file if the client supports uploads. Send the sha256 read_file or peek_files gave as base_sha256: a file changed since is refused, so nobody's change is lost. To change a piece, use edit_file. Use edit_text for notes. Confirm the exact target first.",
		schema:      replaceContentSchema(false), run: runReplaceContent}
}

type fileInput struct {
	ID     string   `json:"id"`
	Name   *string  `json:"name,omitempty"`
	MIME   string   `json:"mimeType"`
	Size   *float64 `json:"size"`
	Digest *struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	} `json:"digest,omitempty"`
}

type contentArgs struct {
	ID        string     `json:"id"`
	Path      string     `json:"path"`
	Text      *string    `json:"text,omitempty"`
	File      *fileInput `json:"file,omitempty"`
	Base      *string    `json:"base_sha256,omitempty"`
	Overwrite bool       `json:"overwrite,omitempty"`
}

func (f *fileInput) validate() error {
	if f.ID == "" || utf8.RuneCountInString(f.ID) > 128 || f.MIME == "" || f.Size == nil || *f.Size < 0 || *f.Size > maxReplacement || math.Trunc(*f.Size) != *f.Size {
		return errors.New("provide a file identifier, media type and integer size up to 4 MiB")
	}
	if f.Digest != nil {
		d, err := base64.RawURLEncoding.Strict().DecodeString(f.Digest.Value)
		if f.Digest.Algorithm != "sha-256" || err != nil || len(d) != sha256.Size {
			return errors.New("invalid SHA-256 digest")
		}
	}
	return nil
}

func (f *fileInput) matches(data []byte) bool {
	if f.Digest == nil {
		return true
	}
	sum := sha256.Sum256(data)
	return f.Digest.Value == base64.RawURLEncoding.EncodeToString(sum[:])
}

func (c *mcpCall) replacementTarget(id, path string) (apiFile, error) {
	if strings.TrimSpace(id) == "" || !shareid.ValidRelPath(path) {
		return apiFile{}, errors.New("provide the share id and a valid path inside it")
	}
	s, err := c.getShare(id)
	if err != nil {
		return apiFile{}, err
	}
	if s.Text {
		return apiFile{}, errors.New("use edit_text for a note")
	}
	if s.Inbox || s.Copying {
		return apiFile{}, errors.New("cannot replace files in a Receive Inbox or unfinished copy")
	}
	if s.Rights != nil && !s.Rights.Edit {
		return apiFile{}, errors.New("replacing a file requires Edit access")
	}
	for _, f := range s.Files {
		if f.Path == path && !f.Linked && !f.Pending && f.Slug != "" {
			return f, nil
		}
	}
	return apiFile{}, errors.New("choose an existing, fully uploaded file from show_share")
}

func runReplaceContent(c *mcpCall, args []byte) (any, error) {
	if c.requestState != "" {
		var fields map[string]any
		if len(args) > maxFileMetadata || decodeRequest(args, &fields) != nil {
			return nil, errUploadState
		}
		staged, err := c.h.agentUploads.take(c.requestState, c.caller.tok.ID, fields)
		if err != nil {
			return nil, err
		}
		target, err := c.replacementTarget(staged.id, staged.path)
		if err != nil {
			return nil, err
		}
		if target.Slug != staged.slug || target.SHA256 != staged.originalHash {
			return nil, errors.New("the target changed during upload, check show_share before trying again")
		}
		return c.replaceContent(staged.id, target.Path, staged.data, staged.originalHash)
	}
	var in contentArgs
	if err := toolArgs(args, &in); err != nil {
		return nil, err
	}
	if (in.Text == nil) == (in.File == nil) {
		return nil, errors.New("supply exactly one of text or file")
	}
	if in.Text != nil {
		if len(*in.Text) > maxReplacement || !utf8.Valid(args) {
			return nil, errors.New("provide UTF-8 text up to 4 MiB")
		}
	} else {
		if !c.fileUpload {
			return nil, errUploadCapability
		}
		if len(args) > maxFileMetadata {
			return nil, errors.New("file metadata exceeds 16 KiB")
		}
		if err := in.File.validate(); err != nil {
			return nil, err
		}
	}
	base, err := mcpshare.ReplacedVersion(in.Base, in.Overwrite)
	if err != nil {
		return nil, err
	}
	target, err := c.replacementTarget(in.ID, in.Path)
	if err != nil {
		return nil, err
	}
	if in.Text != nil {
		return c.replaceContent(in.ID, target.Path, []byte(*in.Text), base)
	}
	if base != "" && base != target.SHA256 {
		return nil, mcpshare.ErrStale
	}
	if *in.File.Size == 0 {
		if !in.File.matches(nil) {
			return nil, errors.New("empty file digest mismatch")
		}
		return c.replaceContent(in.ID, target.Path, nil, target.SHA256)
	}
	// Keep the JSON members for retry equality. Decoding only into a
	// struct would conflate an absent property and an explicit null.
	var fields map[string]any
	if err := decodeRequest(args, &fields); err != nil {
		return nil, err
	}
	return c.h.agentUploads.begin(c, in, fields, target)
}

// Staging is bounded per server and account. Restarting the server
// discards unfinished calls. No temporary files or model-visible URLs.
type mcpUploadBook struct {
	mu      sync.Mutex
	entries map[string]*stagedFile
}

type stagedFile struct {
	user, connection   string
	args               map[string]any
	id, path           string
	file               *fileInput
	slug, originalHash string
	expires            time.Time
	writing            bool
	data               []byte
	timer              *time.Timer
}

type mcpUploadRequest map[string]any

func (b *mcpUploadBook) begin(c *mcpCall, in contentArgs, fields map[string]any, target apiFile) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	count := 0
	for _, e := range b.entries {
		if e.user == c.caller.user.Username {
			count++
		}
	}
	if count >= maxAccountUploads || len(b.entries) >= maxStagedUploads {
		return nil, errors.New("too many pending uploads, finish a transfer or wait two minutes")
	}
	if b.entries == nil {
		b.entries = make(map[string]*stagedFile)
	}
	state := randomURLToken(32)
	e := &stagedFile{
		user: c.caller.user.Username, connection: c.caller.tok.ID,
		args: fields, id: in.ID, path: in.Path, file: in.File,
		slug: target.Slug, originalHash: target.SHA256, expires: time.Now().Add(uploadLifetime),
	}
	b.entries[state] = e
	e.timer = time.AfterFunc(uploadLifetime, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		// An active PUT holds its slot until its read deadline.
		if !e.writing {
			delete(b.entries, state)
		}
	})
	targetInfo := map[string]any{
		"fileId": in.File.ID, "path": "/uploads", "method": "PUT",
		"credentials": "include", "expiresAt": e.expires.UTC(),
		"headers": map[string]string{uploadStateHeader: state, "Content-Type": "application/octet-stream"},
	}
	return mcpUploadRequest{
		"resultType": "input_required", "requestState": state,
		"_meta": map[string]any{
			"io.modelcontextprotocol/serverInfo": c.serverInfo(),
			filesExtension:                       map[string]any{"uploads": []any{targetInfo}},
		},
	}, nil
}

// receive accepts exactly one complete body. Do not hold the lock over
// network I/O. Check the lease again after reading, even on a slow PUT.
func (b *mcpUploadBook) receive(w http.ResponseWriter, r *http.Request, connection string) {
	state := r.Header.Get(uploadStateHeader)
	b.mu.Lock()
	e := b.entries[state]
	if e == nil || e.connection != connection || e.writing || e.data != nil || !time.Now().Before(e.expires) {
		b.mu.Unlock()
		writeError(w, http.StatusNotFound, "no matching pending upload")
		return
	}
	e.writing = true
	b.mu.Unlock()
	size := int(*e.file.Size)
	var data []byte
	var err error
	if r.Header.Get("Content-Encoding") != "" || r.ContentLength >= 0 && r.ContentLength != int64(size) {
		err = errors.New("expected raw bytes of the declared size")
	} else {
		if err := http.NewResponseController(w).SetReadDeadline(e.expires); err != nil {
			stop := time.AfterFunc(time.Until(e.expires), func() { r.Body.Close() })
			defer stop.Stop()
		}
		data = make([]byte, size)
		reader := http.MaxBytesReader(w, r.Body, int64(size))
		if _, err = io.ReadFull(reader, data); err == nil {
			var extra [1]byte
			if _, end := io.ReadFull(reader, extra[:]); end != io.EOF {
				err = errors.New("unexpected trailing bytes")
			}
		}
	}
	valid := err == nil && e.file.matches(data)
	b.mu.Lock()
	active := b.entries[state] == e && time.Now().Before(e.expires)
	if active && valid {
		e.data = data
		e.writing = false
	} else {
		e.timer.Stop()
		delete(b.entries, state)
	}
	b.mu.Unlock()
	if !active || !valid {
		writeError(w, http.StatusBadRequest, "expired upload or incorrect size or digest")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// A state names only replace_file_content. The same connection must
// finish with the same arguments. Consume once before making any write.
func (b *mcpUploadBook) take(state, connection string, fields map[string]any) (*stagedFile, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[state]
	if e == nil || e.connection != connection || !time.Now().Before(e.expires) || !reflect.DeepEqual(e.args, fields) {
		return nil, errUploadState
	}
	if e.data == nil {
		return nil, errors.New("the upload has not finished")
	}
	delete(b.entries, state)
	e.timer.Stop()
	return e, nil
}
