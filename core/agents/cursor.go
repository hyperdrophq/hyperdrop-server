package agents

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path/filepath"
)

// cursor connects through Cursor's install link, which asks the person to
// confirm. A connect over an entry already present, and every disconnect,
// edit ~/.cursor/mcp.json instead, changing only our entry.
type cursor struct{}

func (cursor) id() string   { return "cursor" }
func (cursor) name() string { return "Cursor" }
func (cursor) how() How     { return HowLink }

func (cursor) detect(e Env) (string, bool) {
	if e.GOOS == "darwin" && isDir(sysPath(e, "/Applications/Cursor.app")) {
		return "", true
	}
	return "", isDir(filepath.Join(e.Home, ".cursor"))
}

func (cursor) entryPath(e Env) string      { return filepath.Join(e.Home, ".cursor", "mcp.json") }
func (cursor) entryKeys(s Server) []string { return []string{"mcpServers", s.Name} }

func (c cursor) plan(e Env, s Server, op string) (planned, error) {
	if op == opConnect {
		ent, err := readEntry(e, s, c)
		if err != nil {
			return planned{}, err
		}
		if !ent.found {
			config, _ := json.Marshal(entryOf(s))
			link := "cursor://anysphere.cursor-deeplink/mcp/install?name=" + url.QueryEscape(s.Name) +
				"&config=" + base64.StdEncoding.EncodeToString(config)
			return planned{Change: Change{How: HowLink, Display: link, File: c.entryPath(e), AsksToConfirm: true}}, nil
		}
	}
	return jsonConfigPlan(c, e, s, op, entryOf(s), "")
}
