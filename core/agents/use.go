package agents

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// CheckClient is the client name the self-check initializes as; a use by it
// is never recorded.
const CheckClient = "hyperdrop-connector-check"

// useMu serializes this process's read-modify-write of a use record.
var useMu sync.Mutex

// RecordUse notes that the MCP client clientName started a session at now:
// path holds {clientName: RFC 3339 time} and is rewritten whole through a
// temp file and a rename, so a reader never sees half a file. The
// self-check (CheckClient) and a nameless client are not recorded.
func RecordUse(path, clientName string, now time.Time) error {
	clientName = strings.TrimSpace(clientName)
	if path == "" || clientName == "" || clientName == CheckClient {
		return nil
	}
	useMu.Lock()
	defer useMu.Unlock()
	uses := map[string]string{}
	if data, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(data, &uses) != nil {
			uses = map[string]string{}
		}
	}
	uses[clientName] = now.UTC().Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(uses, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(append(data, '\n'))
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		os.Remove(tmp.Name())
	}
	return werr
}

// ReadUse is the use record at path: each client name with the time it last
// started a session. A missing or unreadable record is empty.
func ReadUse(path string) map[string]time.Time {
	out := map[string]time.Time{}
	if path == "" {
		return out
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var raw map[string]string
	if json.Unmarshal(data, &raw) != nil {
		return out
	}
	for name, v := range raw {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			out[name] = t
		}
	}
	return out
}

// InitializedHandler is an MCP server's ServerOptions.InitializedHandler
// that records the client's name in the use record at usePath. A failed
// record leaves the session as it is. No path means no handler.
func InitializedHandler(usePath string) func(context.Context, *mcp.InitializedRequest) {
	if usePath == "" {
		return nil
	}
	return func(_ context.Context, req *mcp.InitializedRequest) {
		if req == nil || req.Session == nil {
			return
		}
		if p := req.Session.InitializeParams(); p != nil && p.ClientInfo != nil {
			_ = RecordUse(usePath, p.ClientInfo.Name, time.Now())
		}
	}
}

// agentForClient is the agent whose MCP client initializes with name, or ""
// for a client no agent here is known by.
func agentForClient(name string) string {
	switch name {
	case "claude-code":
		return "claude-code"
	case "claude-ai":
		return "claude-desktop"
	case "cursor-vscode":
		return "cursor"
	case "Visual Studio Code":
		return "vscode"
	case "codex-mcp-client":
		return "codex"
	case "gemini-cli-mcp-client":
		return "gemini"
	}
	return ""
}
