package agents

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
)

// renameFile is os.Rename, replaced in tests to exercise writeChecked's
// cleanup when the final rename fails.
var renameFile = os.Rename

// Snapshot is a config file as Plan read it; Apply refuses when the file no
// longer matches it.
type Snapshot struct {
	Path   string
	Exists bool
	Sum    string // hex SHA-256 of the bytes read; "" when the file does not exist
}

// readConfig reads path together with a Snapshot of what was read, so a
// later writeChecked can tell whether the file moved under us. A missing
// file is not an error: Snapshot.Exists is false and data is nil. A symlink
// to a missing file is an error, so the link is never replaced by a file.
func readConfig(path string) ([]byte, Snapshot, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if dest, lerr := os.Readlink(path); lerr == nil {
			return nil, Snapshot{Path: path}, fmt.Errorf("it links to %s, which is missing", dest)
		}
		return nil, Snapshot{Path: path}, nil
	}
	if err != nil {
		return nil, Snapshot{Path: path}, err
	}
	return data, Snapshot{Path: path, Exists: true, Sum: sha256Hex(data)}, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// jsonPointer builds an RFC 6901 pointer from plain key segments, escaping
// "~" and "/" as the pointer syntax requires.
func jsonPointer(keys []string) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteByte('/')
		k = strings.ReplaceAll(k, "~", "~0")
		k = strings.ReplaceAll(k, "/", "~1")
		b.WriteString(k)
	}
	return b.String()
}

type jsonPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// parseHuJSON parses data as HuJSON (JSON plus comments and trailing
// commas), treating a missing or empty file as an empty object. A file that
// does not parse answers a CodedError "config-unreadable" so a caller never
// writes over a config it could not read.
func parseHuJSON(data []byte) (hujson.Value, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("{}")
	}
	val, err := hujson.Parse(data)
	if err != nil {
		return hujson.Value{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("not valid JSON: %v", err)}
	}
	return val, nil
}

// setJSONEntry sets obj[keys[0]]...[keys[n-1]] = entry, creating missing
// objects along the way, and returns the new bytes. Comments, trailing
// commas, key order and every byte outside the entry are kept. The entry is
// laid out like the file: a new member takes its first sibling's indent (or
// its parent's indent plus one unit in an empty or new parent, the unit
// being the indent of the file's first member, two spaces when unknown), a
// member of a single-line object stays on that line, and a trailing comma
// style carries over to the new last member. A replaced entry keeps its key
// and position.
func setJSONEntry(data []byte, keys []string, entry any) ([]byte, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("setJSONEntry: no keys")
	}
	empty := len(bytes.TrimSpace(data)) == 0
	val, err := parseHuJSON(data)
	if err != nil {
		return nil, err
	}
	root, ok := val.Value.(*hujson.Object)
	if !ok {
		return nil, &CodedError{Code: "config-unreadable", Message: "the file does not hold a JSON object"}
	}
	unit := "  "
	if len(root.Members) > 0 {
		if ind, multiline := memberIndent(root.Members[0]); multiline && ind != "" {
			unit = ind
		}
	}
	obj, parentIndent := root, ""
	for i, k := range keys {
		last := i == len(keys)-1
		idx := memberIndex(obj, k)
		if idx < 0 {
			var v any = entry
			for j := len(keys) - 1; j > i; j-- {
				v = map[string]any{keys[j]: v}
			}
			if err := appendMember(obj, k, v, parentIndent, unit); err != nil {
				return nil, err
			}
			break
		}
		m := &obj.Members[idx]
		ind, multiline := memberIndent(*m)
		if last {
			v, err := layoutValue(entry, ind, unit, multiline)
			if err != nil {
				return nil, err
			}
			m.Value.Value = v
			break
		}
		child, ok := m.Value.Value.(*hujson.Object)
		if !ok {
			return nil, &CodedError{Code: "config-unreadable",
				Message: fmt.Sprintf("%s is not an object", strings.Join(keys[:i+1], "."))}
		}
		obj, parentIndent = child, ind
	}
	out := val.Pack()
	if empty {
		out = append(out, '\n')
	}
	return out, nil
}

// memberIndex is the index of obj's member named name, or -1.
func memberIndex(obj *hujson.Object, name string) int {
	for i, m := range obj.Members {
		if lit, ok := m.Name.Value.(hujson.Literal); ok && lit.String() == name {
			return i
		}
	}
	return -1
}

// memberIndent is the whitespace m's line starts with; multiline is false
// when m shares a line with what comes before it.
func memberIndent(m hujson.ObjectMember) (indent string, multiline bool) {
	lead := string(m.Name.BeforeExtra)
	i := strings.LastIndexByte(lead, '\n')
	if i < 0 {
		return "", false
	}
	tail := lead[i+1:]
	return tail[:len(tail)-len(strings.TrimLeft(tail, " \t"))], true
}

// blank reports extra holding whitespace only, no comment.
func blank(extra hujson.Extra) bool { return strings.TrimSpace(string(extra)) == "" }

// layoutValue encodes v, indented with unit from a line starting with
// indent when multiline, on one line otherwise.
func layoutValue(v any, indent, unit string, multiline bool) (hujson.ValueTrimmed, error) {
	var raw []byte
	var err error
	if multiline {
		raw, err = json.MarshalIndent(v, indent, unit)
	} else {
		raw, err = json.Marshal(v)
	}
	if err != nil {
		return nil, err
	}
	parsed, err := hujson.Parse(raw)
	if err != nil {
		return nil, err
	}
	return parsed.Value, nil
}

// appendMember adds name: v as obj's last member, laid out like obj's
// members, or one unit deeper than parentIndent when obj is empty.
func appendMember(obj *hujson.Object, name string, v any, parentIndent, unit string) error {
	var lead, sep hujson.Extra
	var indent string
	multiline := true
	if n := len(obj.Members); n > 0 {
		first := obj.Members[0]
		indent, multiline = memberIndent(first)
		if multiline {
			lead = hujson.Extra("\n" + indent)
		} else {
			lead = append(hujson.Extra(nil), first.Name.BeforeExtra...)
		}
		sep = append(hujson.Extra(nil), first.Value.BeforeExtra...)
	} else {
		indent = parentIndent + unit
		lead = hujson.Extra("\n" + indent)
		sep = hujson.Extra(" ")
		if blank(obj.AfterExtra) {
			obj.AfterExtra = hujson.Extra("\n" + parentIndent)
		}
	}
	value, err := layoutValue(v, indent, unit, multiline)
	if err != nil {
		return err
	}
	member := hujson.ObjectMember{
		Name:  hujson.Value{BeforeExtra: lead, Value: hujson.String(name)},
		Value: hujson.Value{BeforeExtra: sep, Value: value},
	}
	if n := len(obj.Members); n > 0 && obj.Members[n-1].Value.AfterExtra != nil {
		member.Value.AfterExtra = hujson.Extra{} // keep the trailing comma style
	}
	obj.Members = append(obj.Members, member)
	return nil
}

// removeJSONEntry deletes obj[keys[0]]...[keys[n-1]]; removed is false when
// it was absent, in which case data is returned unchanged. The parent keeps
// its trailing comma style, and a parent left empty with only whitespace
// inside closes as {}, so removing an entry setJSONEntry added gives back
// the original bytes.
func removeJSONEntry(data []byte, keys []string) ([]byte, bool, error) {
	if len(keys) == 0 {
		return nil, false, fmt.Errorf("removeJSONEntry: no keys")
	}
	val, err := parseHuJSON(data)
	if err != nil {
		return nil, false, err
	}
	p := jsonPointer(keys)
	if val.Find(p) == nil {
		return data, false, nil
	}
	parentPtr := jsonPointer(keys[:len(keys)-1])
	trailing := false
	if parent, ok := val.Find(parentPtr).Value.(*hujson.Object); ok && len(parent.Members) > 0 {
		trailing = parent.Members[len(parent.Members)-1].Value.AfterExtra != nil
	}
	patch, err := json.Marshal([]jsonPatchOp{{Op: "remove", Path: p}})
	if err != nil {
		return nil, false, err
	}
	if err := val.Patch(patch); err != nil {
		return nil, false, fmt.Errorf("removing %s: %w", p, err)
	}
	if parent, ok := val.Find(parentPtr).Value.(*hujson.Object); ok {
		if n := len(parent.Members); n > 0 {
			last := &parent.Members[n-1].Value
			switch {
			case trailing && last.AfterExtra == nil:
				last.AfterExtra = hujson.Extra{}
			case !trailing && last.AfterExtra != nil:
				parent.AfterExtra = append(last.AfterExtra, parent.AfterExtra...)
				last.AfterExtra = nil
			}
		} else if blank(parent.AfterExtra) {
			parent.AfterExtra = nil
		}
	}
	return val.Pack(), true, nil
}

// tomlHeader is the table header for dotted keys, e.g. [mcp_servers.hyperdrop].
func tomlHeader(keys []string) string { return "[" + strings.Join(keys, ".") + "]" }

// decodeTOML parses data as TOML, an empty file being an empty document. A
// file that does not parse answers a CodedError "config-unreadable".
func decodeTOML(data []byte) (map[string]any, error) {
	doc := map[string]any{}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("not valid TOML: %v", err)}
	}
	return doc, nil
}

// tomlValue is the value at keys in a decoded document, and whether it is
// there.
func tomlValue(doc map[string]any, keys []string) (any, bool) {
	var cur any = doc
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// tomlTableName reads a table header line ([a.b] or [[a.b]]) as its dotted
// name, with whitespace and a trailing comment dropped, so `[ a . b ] # x`
// reads a.b. isHeader is false for any other line. A header with a quoted
// key reads "", which no plain name matches.
func tomlTableName(line string) (name string, isHeader bool) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "[") {
		return "", false
	}
	if i := strings.IndexByte(t, '#'); i >= 0 && !strings.ContainsAny(t[:i], `"'`) {
		t = strings.TrimSpace(t[:i])
	}
	if strings.ContainsAny(t, `"'`) {
		return "", true
	}
	t = strings.TrimPrefix(strings.TrimPrefix(t, "["), "[")
	t = strings.TrimSuffix(strings.TrimSuffix(t, "]"), "]")
	return strings.Join(strings.Fields(t), ""), true
}

// hasTOMLTable reports whether content opens the table at keys with a plain
// header line, the only form setTOMLTable and removeTOMLTable edit.
func hasTOMLTable(content string, keys []string) bool {
	name := strings.Join(keys, ".")
	for _, l := range strings.Split(content, "\n") {
		if n, ok := tomlTableName(l); ok && n == name {
			return true
		}
	}
	return false
}

// setTOMLTable replaces or appends the table at keys with body lines. It is
// line based: everything outside the table and its subtables is kept byte
// for byte.
func setTOMLTable(content string, keys []string, body []string) string {
	content, _ = removeTOMLTable(content, keys)
	content = strings.TrimRight(content, "\n")
	if content != "" {
		content += "\n\n"
	}
	content += tomlHeader(keys) + "\n"
	for _, line := range body {
		content += line + "\n"
	}
	return content
}

// removeTOMLTable strips the table at keys and every subtable under it
// (keys plus more dotted parts): each one's header line and every line up
// to (but not including) the next header or EOF, except the run of comment
// and blank lines directly above that next header, which belongs to it. A
// blank line that run starts with is dropped when the kept text already
// ends in one. removed is false when no such table was present, in which
// case content is returned unchanged.
func removeTOMLTable(content string, keys []string) (string, bool) {
	name := strings.Join(keys, ".")
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	var held []string // comment and blank lines since our table's last other line
	skipping := false
	removed := false
	for _, l := range lines {
		if n, ok := tomlTableName(l); ok {
			if n == name || strings.HasPrefix(n, name+".") {
				skipping, removed, held = true, true, nil
				continue
			}
			if skipping {
				for len(held) > 0 && strings.TrimSpace(held[0]) == "" &&
					(len(out) == 0 || strings.TrimSpace(out[len(out)-1]) == "") {
					held = held[1:]
				}
				out = append(out, held...)
				skipping, held = false, nil
			}
		}
		if !skipping {
			out = append(out, l)
			continue
		}
		if t := strings.TrimSpace(l); t == "" || strings.HasPrefix(t, "#") {
			held = append(held, l)
		} else {
			held = nil
		}
	}
	if !removed {
		return content, false
	}
	return strings.Join(out, "\n"), true
}

// writeChecked re-reads snap.Path and refuses "config-changed" when its
// existence or hash differs from snap; otherwise it writes a backup when the
// file existed, then writes data to a temp file in the same directory (the
// old file's mode, 0600 for a new file, parent dirs 0700) and renames it
// into place. When snap.Path is a symlink, the file it resolves to is the
// one written, with the backup and the temp file beside it, so the link
// stays a link. backup is "" when no file existed to back up. The temp file
// is removed on any failure after it is created, so a failed chmod or
// rename leaves nothing behind.
func writeChecked(snap Snapshot, data []byte, now time.Time) (string, error) {
	cur, err := os.ReadFile(snap.Path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if exists != snap.Exists || (exists && sha256Hex(cur) != snap.Sum) {
		return "", &CodedError{Code: "config-changed", Message: fmt.Sprintf("%s changed since it was read", snap.Path)}
	}

	target := snap.Path
	if li, err := os.Lstat(snap.Path); err == nil && li.Mode()&os.ModeSymlink != 0 {
		if target, err = filepath.EvalSymlinks(snap.Path); err != nil {
			return "", err
		}
	}
	mode := os.FileMode(0o600)
	if exists {
		if fi, err := os.Stat(target); err == nil {
			mode = fi.Mode().Perm()
		}
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", err
	}

	var backup string
	if exists {
		if backup, err = writeBackup(target+".hyperdrop-backup-"+now.Format("20060102-150405"), cur); err != nil {
			return "", err
		}
	}

	tmp := target + ".hyperdrop-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		os.Remove(tmp)
		return backup, err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return backup, err
	}
	if err := renameFile(tmp, target); err != nil {
		os.Remove(tmp)
		return backup, err
	}
	return backup, nil
}

// writeBackup writes data to a new file named base, or base-2, base-3 and
// so on when that name is taken, and answers the name used. The file is
// created exclusively, so an existing backup is never overwritten.
func writeBackup(base string, data []byte) (string, error) {
	for n := 1; n <= 1000; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(name)
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("%s: too many backups with this name", base)
}
