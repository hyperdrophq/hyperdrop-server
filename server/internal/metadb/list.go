package metadb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ListQuery is one page request against the drops table.
type ListQuery struct {
	Owner        string // "" = every owner (admin)
	Name         string // case-insensitive substring of the name
	Kind         string // "" = drops that are not catches; "catch" = catches only
	Offset       int    // ignored when After is set
	Limit        int    // <= 0 means DefaultListLimit; capped at MaxListLimit
	After        string // keyset cursor from a previous page's NextCursor
	MaxFiles     int    // per-row files window; <= 0 = DefaultMaxFilesPerDrop
	MaxPageFiles int    // per-page files ceiling; <= 0 = DefaultMaxFilesPerPage
}

const (
	DefaultListLimit       = 500
	MaxListLimit           = 2000
	DefaultMaxFilesPerDrop = 100
	DefaultMaxFilesPerPage = 50000
)

// ListPage is one page of drops, with totals over the whole filter.
type ListPage struct {
	Drops      []Drop
	Total      int    // rows matching the filter, whatever the page
	TotalBytes int64  // committed bytes across the filter (owner_stats when unfiltered)
	NextCursor string // "" when this was the last page
}

func parseCursor(c string) (created int64, id string, err error) {
	ns, id, ok := strings.Cut(c, ":")
	if !ok {
		return 0, "", fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	created, err = strconv.ParseInt(ns, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	return created, id, nil
}

func cursorOf(d Drop) string { return strconv.FormatInt(toNS(d.CreatedAt), 10) + ":" + d.ID }

// List answers one page. Ids come out of an index alone (owner+created, or
// the covering name index when searching), so the rows OFFSET skips are
// never read; the page's rows are then fetched by id. Totals come from
// owner_stats when nothing but owner and kind filter, and from a covered
// count otherwise.
func (db *DB) List(q ListQuery) (page ListPage, err error) {
	if q.Limit <= 0 {
		q.Limit = DefaultListLimit
	}
	if q.Limit > MaxListLimit {
		q.Limit = MaxListLimit
	}
	if q.MaxFiles <= 0 {
		q.MaxFiles = DefaultMaxFilesPerDrop
	}
	if q.MaxPageFiles <= 0 {
		q.MaxPageFiles = DefaultMaxFilesPerPage
	}
	catch := 0
	if q.Kind == "catch" {
		catch = 1
	}
	var afterCreated int64
	var afterID string
	if q.After != "" {
		if afterCreated, afterID, err = parseCursor(q.After); err != nil {
			return ListPage{}, err
		}
	}
	name := strings.ToLower(q.Name)

	err = db.read(func(tx *sql.Tx) error {
		where := []string{"catch = ?"}
		args := []any{catch}
		index := "drops_created"
		if q.Owner != "" {
			where = append(where, "owner = ?")
			args = append(args, q.Owner)
			index = "drops_owner_created"
		}
		if name != "" {
			where = append(where, "instr(name_lower, ?) > 0")
			args = append(args, name)
			if q.Owner != "" {
				index = "drops_owner_name"
			}
		}
		if q.After != "" {
			where = append(where, "(created_at, id) < (?, ?)")
			args = append(args, afterCreated, afterID)
		}
		cond := strings.Join(where, " AND ")

		// Total and bytes.
		if name == "" && q.Owner != "" && catch == 0 {
			// owner_stats counts every drop of the owner including catches; subtract them.
			var drops int
			var bytes int64
			if err := tx.QueryRow(`SELECT coalesce(drops,0), coalesce(bytes,0) FROM owner_stats WHERE owner = ?`, q.Owner).Scan(&drops, &bytes); err != nil && err != sql.ErrNoRows {
				return err
			}
			var cDrops int
			var cBytes int64
			if err := tx.QueryRow(`SELECT count(*), coalesce(sum(bytes),0) FROM drops WHERE owner = ? AND catch = 1`, q.Owner).Scan(&cDrops, &cBytes); err != nil {
				return err
			}
			page.Total, page.TotalBytes = drops-cDrops, bytes-cBytes
		} else {
			countArgs := args
			if q.After != "" {
				countArgs = args[:len(args)-2]
			}
			countCond := cond
			if q.After != "" {
				countCond = strings.Join(where[:len(where)-1], " AND ")
			}
			if err := tx.QueryRow(`SELECT count(*), coalesce(sum(bytes),0) FROM drops INDEXED BY `+index+` WHERE `+countCond, countArgs...).Scan(&page.Total, &page.TotalBytes); err != nil {
				return err
			}
		}

		// Page ids.
		idQ := `SELECT id FROM drops INDEXED BY ` + index + ` WHERE ` + cond + ` ORDER BY created_at DESC, id DESC LIMIT ?`
		idArgs := append(append([]any{}, args...), q.Limit)
		if q.After == "" && q.Offset > 0 {
			idQ += ` OFFSET ?`
			idArgs = append(idArgs, q.Offset)
		}
		rows, err := tx.Query(idQ, idArgs...)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()

		if page.Drops, err = fetchPage(tx, ids, q.MaxFiles, q.MaxPageFiles); err != nil {
			return err
		}
		if len(ids) == q.Limit {
			page.NextCursor = cursorOf(page.Drops[len(page.Drops)-1])
		}
		return nil
	})
	return
}

// idSet encodes an id set as the JSON array json_each() walks. A page holds
// up to MaxListLimit ids, which a bound-parameter list could not carry.
func idSet(ids []string) string {
	b, err := json.Marshal(ids)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// qualify prefixes every column of a select list with a table alias, so one
// column list serves both a bare select and a joined one.
func qualify(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = alias + "." + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// fetchPage reads a whole listing page in five queries, whatever the page
// size: the drop rows, the files window, the folders, the scheduled rows and
// the sources. Each one drives json_each() over the id set and seeks the
// child table's primary key, so the work is the page's rows and no more.
// Drops come back in the order the index handed the ids over.
func fetchPage(tx *sql.Tx, ids []string, maxFiles, pageFiles int) ([]Drop, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	set := idSet(ids)
	byID := make(map[string]*Drop, len(ids))
	rows, err := tx.Query(`SELECT `+qualify("d", dropCols)+` FROM json_each(?) j JOIN drops d ON d.id = j.value`, set)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		d, err := scanDropRow(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		byID[d.ID] = &d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	order := make([]*Drop, 0, len(ids))
	for _, id := range ids {
		if d := byID[id]; d != nil {
			order = append(order, d)
		}
	}

	// The per-drop window is what the row cap allows within what the page
	// budget has left, and the files counter says how much of it the drop
	// fills, so the whole page's windows are known before a file is read.
	budget := pageFiles
	windows := make([][2]any, 0, len(order))
	for _, d := range order {
		window := maxFiles
		if budget < window {
			window = budget
		}
		take := min(window, d.FileCount)
		budget -= take
		if take > 0 {
			windows = append(windows, [2]any{d.ID, window})
		}
	}
	if len(windows) > 0 {
		spec, err := json.Marshal(windows)
		if err != nil {
			return nil, err
		}
		rows, err = tx.Query(`SELECT `+fileCols+`, drop_id FROM (
			SELECT `+qualify("f", fileCols)+`, f.drop_id, w.n AS n,
				row_number() OVER (PARTITION BY f.drop_id ORDER BY f.path) AS rn
			FROM (SELECT json_extract(value, '$[0]') AS id, json_extract(value, '$[1]') AS n FROM json_each(?)) w
			JOIN files f ON f.drop_id = w.id)
			WHERE rn <= n ORDER BY drop_id, path`, string(spec))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			f, err := scanFileRow(rows, &id)
			if err != nil {
				rows.Close()
				return nil, err
			}
			if d := byID[id]; d != nil {
				d.Files = append(d.Files, f)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	rows, err = tx.Query(`SELECT fo.drop_id, fo.path FROM json_each(?) j JOIN folders fo ON fo.drop_id = j.value
		ORDER BY fo.drop_id, fo.path`, set)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, folder string
		if err := rows.Scan(&id, &folder); err != nil {
			rows.Close()
			return nil, err
		}
		if d := byID[id]; d != nil {
			d.Folders = append(d.Folders, folder)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.Query(`SELECT `+qualify("s", scheduledCols)+`, s.drop_id FROM json_each(?) j
		JOIN scheduled s ON s.drop_id = j.value ORDER BY s.drop_id, s.kind`, set)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		sc, err := scanScheduledRow(rows, &id)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if d := byID[id]; d != nil {
			d.Scheduled = append(d.Scheduled, sc)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.Query(`SELECT `+sourceCols+`, s.drop_id FROM json_each(?) j
		JOIN drop_sources s ON s.drop_id = j.value ORDER BY s.drop_id, s.position`, set)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		src, err := scanSourceRow(rows, &id)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if d := byID[id]; d != nil {
			d.Sources = append(d.Sources, src)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]Drop, 0, len(order))
	for _, d := range order {
		d.Truncated = d.FileCount > len(d.Files)
		out = append(out, *d)
	}
	return out, nil
}
