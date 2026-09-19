package metadb

import (
	"database/sql"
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

		budget := q.MaxPageFiles
		for _, id := range ids {
			window := q.MaxFiles
			if budget < window {
				window = budget
			}
			d, err := scanDrop(tx, id, max(window, 1))
			if err != nil {
				return err
			}
			if window == 0 {
				d.Files = nil
				d.Truncated = d.FileCount > 0
			}
			budget -= len(d.Files)
			page.Drops = append(page.Drops, d)
		}
		if len(ids) == q.Limit {
			page.NextCursor = cursorOf(page.Drops[len(page.Drops)-1])
		}
		return nil
	})
	return
}
