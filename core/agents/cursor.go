package agents

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"unicode/utf16"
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

// restart is empty: Cursor loads a changed mcp.json by itself.
func (cursor) restart(Env) string { return "" }

func (c cursor) plan(e Env, s Server, op string) (planned, error) {
	if op == opConnect {
		ent, err := readEntry(e, s, c)
		if err != nil {
			return planned{}, err
		}
		if !ent.found {
			config, err := linkJSON(entryOf(s))
			if err != nil {
				return planned{}, err
			}
			link := "cursor://anysphere.cursor-deeplink/mcp/install?name=" + url.QueryEscape(s.Name) +
				"&config=" + base64.StdEncoding.EncodeToString(config)
			return planned{Change: Change{How: HowLink, Display: link, File: c.entryPath(e), AsksToConfirm: true}}, nil
		}
	}
	return jsonConfigPlan(c, e, s, op, entryOf(s), "")
}

// linkJSON encodes v as ASCII-only JSON whose standard base64 never holds
// '+' or '/', characters a URL query parser may turn into a space or a
// separator. Base64 emits them only for a byte of 0x80 or above, or for
// '>', '?', '~' or DEL in a triple's last byte, so every non-ASCII rune and
// those four characters (which appear only inside strings) are written as
// \uXXXX escapes.
func linkJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, r := range string(raw) {
		switch {
		case r == '>' || r == '?' || r == '~' || r == 0x7f:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r >= 0x80:
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, `\u%04x`, u)
			}
		default:
			b.WriteRune(r)
		}
	}
	return []byte(b.String()), nil
}
