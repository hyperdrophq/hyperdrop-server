package metadb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ListQuery is one page request against the shares table.
type ListQuery struct {
	Owner        string // required: every listing is one account's
	Name         string // case-insensitive substring of the name
	Kind         string // "" = shares that are not inboxes; "receive" = inboxes only; anything else is refused
	Offset       int    // ignored when After is set
	Limit        int    // <= 0 means DefaultListLimit; capped at MaxListLimit
	After        string // keyset cursor from a previous page's NextCursor
	MaxFiles     int    // per-row files window; <= 0 = DefaultMaxFilesPerShare
	MaxPageFiles int    // per-page files ceiling; <= 0 = DefaultMaxFilesPerPage
}

// searchIndex is the index a name search reads alone: every column the
// totals and the page ids need is in it.
const searchIndex = "shares_owner_search"

// listCountSQL and listIDsSQL are the two statements List runs over index.
func listCountSQL(index, cond string) string {
	return `SELECT count(*), coalesce(sum(bytes),0) FROM shares INDEXED BY ` + index + ` WHERE ` + cond
}

func listIDsSQL(index, cond string) string {
	return `SELECT id FROM shares INDEXED BY ` + index + ` WHERE ` + cond + ` ORDER BY created_at DESC, id DESC LIMIT ?`
}

const (
	DefaultListLimit        = 500
	MaxListLimit            = 2000
	DefaultMaxFilesPerShare = 100
	DefaultMaxFilesPerPage  = 50000
)

// ListPage is one page of shares, with totals over the whole filter.
type ListPage struct {
	Shares     []Share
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

func cursorOf(d Share) string { return strconv.FormatInt(toNS(d.CreatedAt), 10) + ":" + d.ID }

// List answers one page. Ids come out of an index alone (owner+created, or
// the covering search index when searching), so the rows OFFSET skips are
// never read; the page's rows are then fetched by id. Totals come from
// owner_stats when nothing but owner and kind filter, and from a covered
// count otherwise. A query naming no owner, or a kind other than "" and
// "receive", is refused with ErrBadRequest.
func (db *DB) List(q ListQuery) (page ListPage, err error) {
	if q.Owner == "" {
		return ListPage{}, fmt.Errorf("%w: a listing names its owner", ErrBadRequest)
	}
	if q.Limit <= 0 {
		q.Limit = DefaultListLimit
	}
	if q.Limit > MaxListLimit {
		q.Limit = MaxListLimit
	}
	if q.MaxFiles <= 0 {
		q.MaxFiles = DefaultMaxFilesPerShare
	}
	if q.MaxPageFiles <= 0 {
		q.MaxPageFiles = DefaultMaxFilesPerPage
	}
	inbox := 0
	switch q.Kind {
	case "":
	case "receive":
		inbox = 1
	default:
		return ListPage{}, fmt.Errorf("%w: kind %q", ErrBadRequest, q.Kind)
	}
	var afterCreated int64
	var afterID string
	if q.After != "" {
		if afterCreated, afterID, err = parseCursor(q.After); err != nil {
			return ListPage{}, err
		}
	}
	name := searchKey(q.Name)

	err = db.read(func(tx *sql.Tx) error {
		where := []string{"inbox = ?", "owner = ?"}
		args := []any{inbox, q.Owner}
		index := "shares_owner_created"
		if name != "" {
			where = append(where, "instr(name_lower, ?) > 0")
			args = append(args, name)
			index = searchIndex
		}
		// The totals count every match; only the page stops at the cursor.
		countCond, countArgs := strings.Join(where, " AND "), slices.Clone(args)
		if q.After != "" {
			where = append(where, "(created_at, id) < (?, ?)")
			args = append(args, afterCreated, afterID)
		}
		cond := strings.Join(where, " AND ")

		// Total and bytes.
		if name == "" && inbox == 0 {
			// owner_stats counts every share of the owner including inboxes; subtract them.
			var shares int
			var bytes int64
			if err := tx.QueryRow(`SELECT coalesce(shares,0), coalesce(bytes,0) FROM owner_stats WHERE owner = ?`, q.Owner).Scan(&shares, &bytes); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			var cShares int
			var cBytes int64
			if err := tx.QueryRow(`SELECT count(*), coalesce(sum(bytes),0) FROM shares WHERE owner = ? AND inbox = 1`, q.Owner).Scan(&cShares, &cBytes); err != nil {
				return err
			}
			page.Total, page.TotalBytes = shares-cShares, bytes-cBytes
		} else {
			if err := tx.QueryRow(listCountSQL(index, countCond), countArgs...).Scan(&page.Total, &page.TotalBytes); err != nil {
				return err
			}
		}

		// Page ids.
		idQ := listIDsSQL(index, cond)
		idArgs := append(append([]any{}, args...), q.Limit)
		if q.After == "" && q.Offset > 0 {
			idQ += ` OFFSET ?`
			idArgs = append(idArgs, q.Offset)
		}
		ids, err := queryStrings(tx, idQ, idArgs...)
		if err != nil {
			return err
		}

		if page.Shares, err = fetchPage(tx, ids, q.MaxFiles, q.MaxPageFiles, true); err != nil {
			return err
		}
		if len(ids) == q.Limit {
			page.NextCursor = cursorOf(page.Shares[len(page.Shares)-1])
		}
		return nil
	})
	return
}

// idSet encodes a string set as the JSON array json_each() walks. A page
// holds up to MaxListLimit ids, which a bound-parameter list could not carry.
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

// fetchPage reads a whole listing page in five batched queries (the share
// rows, the folders, the scheduled rows, the sources and the file keys), each driving
// json_each() over the id set and seeking the child table's primary key, plus
// one bounded read per share that shows files. Every read is limited to the
// rows the page displays, so a share of 100,000 files costs its window and not
// its file count. maxFiles <= 0 reads every file of every share and ignores
// pageFiles. Shares come back in the order the index handed the ids over, and
// an id naming no share is absent. A share's files are skipped outright when its
// files counter is zero: files_ai and files_ad keep that counter in the same
// statement as every insert and delete of a files row. withKeys adds a fifth
// read: the file keys of the files each stored share's window shows, by slug,
// in Share.FileKeys (a non-nil map, empty when none is minted). A share with
// sources, a share with no window and an inbox keep FileKeys nil, and without
// withKeys every share does.
func fetchPage(tx *sql.Tx, ids []string, maxFiles, pageFiles int, withKeys bool) ([]Share, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	set := idSet(ids)
	byID := make(map[string]*Share, len(ids))
	rows, err := tx.Query(`SELECT `+qualify("d", shareCols)+` FROM json_each(?) j JOIN shares d ON d.id = j.value`, set)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		d, err := scanShareRow(rows)
		if err != nil {
			return err
		}
		byID[d.ID] = &d
		return nil
	})
	if err != nil {
		return nil, err
	}
	order := make([]*Share, 0, len(ids))
	for _, id := range ids {
		if d := byID[id]; d != nil {
			order = append(order, d)
		}
	}

	// The per-share window is what the row cap allows within what the page
	// budget has left, and the files counter says how much of it the share
	// fills, so the whole page's windows are known before a file is read.
	// An uncapped read has no budget: its window is a LIMIT of -1, which
	// SQLite reads as no limit at all.
	budget := pageFiles
	type window struct {
		d *Share
		n int
	}
	windows := make([]window, 0, len(order))
	for _, d := range order {
		if maxFiles <= 0 {
			if d.FileCount > 0 {
				windows = append(windows, window{d: d, n: -1})
			}
			continue
		}
		n := min(maxFiles, budget)
		take := min(n, d.FileCount)
		budget -= take
		if take > 0 {
			windows = append(windows, window{d: d, n: n})
		}
	}
	if len(windows) > 0 {
		// One prepared seek per share down the (share_id, path) primary key,
		// stopped at the window: the share's own file count never enters it.
		stmt, err := tx.Prepare(`SELECT ` + fileCols + ` FROM files WHERE share_id = ? ORDER BY path LIMIT ?`)
		if err != nil {
			return nil, err
		}
		defer stmt.Close()
		for _, w := range windows {
			rows, err := stmt.Query(w.d.ID, w.n)
			if err != nil {
				return nil, err
			}
			err = eachRow(rows, func() error {
				f, err := scanFileRow(rows)
				if err != nil {
					return err
				}
				w.d.Files = append(w.d.Files, f)
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}

	rows, err = tx.Query(`SELECT fo.share_id, fo.path FROM json_each(?) j JOIN folders fo ON fo.share_id = j.value
		ORDER BY fo.share_id, fo.path`, set)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var id, folder string
		if err := rows.Scan(&id, &folder); err != nil {
			return err
		}
		if d := byID[id]; d != nil {
			d.Folders = append(d.Folders, folder)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	rows, err = tx.Query(`SELECT `+qualify("s", scheduledCols)+`, s.share_id FROM json_each(?) j
		JOIN scheduled s ON s.share_id = j.value ORDER BY s.share_id, s.kind`, set)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var id string
		sc, err := scanScheduledRow(rows, &id)
		if err != nil {
			return err
		}
		if d := byID[id]; d != nil {
			d.Scheduled = append(d.Scheduled, sc)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	rows, err = tx.Query(`SELECT `+sourceCols+`, s.share_id FROM json_each(?) j
		JOIN share_sources s ON s.share_id = j.value ORDER BY s.share_id, s.position`, set)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var id string
		src, err := scanSourceRow(rows, &id)
		if err != nil {
			return err
		}
		if d := byID[id]; d != nil {
			d.Sources = append(d.Sources, src)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if withKeys {
		// Only a stored share's window needs keys: the pairs of the files
		// the page shows, sought down file_links_file. A linked share's
		// entries come from the walk, so its keys, a windowless share's and
		// an inbox's stay nil for the caller to read.
		var pairs [][2]string
		for _, d := range order {
			if len(d.Sources) > 0 || d.Inbox || len(d.Files) == 0 {
				continue
			}
			d.FileKeys = map[string]string{}
			for _, f := range d.Files {
				pairs = append(pairs, [2]string{d.ID, f.Slug})
			}
		}
		if len(pairs) > 0 {
			b, err := json.Marshal(pairs)
			if err != nil {
				return nil, err
			}
			rows, err = tx.Query(`SELECT l.share_id, l.slug, l.file_key FROM json_each(?) j
				JOIN file_links l ON l.share_id = j.value ->> 0 AND l.slug = j.value ->> 1`, string(b))
			if err != nil {
				return nil, err
			}
			err = eachRow(rows, func() error {
				var id, slug, key string
				if err := rows.Scan(&id, &slug, &key); err != nil {
					return err
				}
				if d := byID[id]; d != nil {
					d.FileKeys[slug] = key
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}

	out := make([]Share, 0, len(order))
	for _, d := range order {
		d.Truncated = maxFiles > 0 && d.FileCount > len(d.Files)
		out = append(out, *d)
	}
	return out, nil
}
