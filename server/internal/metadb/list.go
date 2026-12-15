package metadb

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	return `SELECT id, created_at FROM shares INDEXED BY ` + index + ` WHERE ` + cond + ` ORDER BY created_at DESC, id DESC LIMIT ?`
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
// never read; the page's rows are then fetched by id, in pieces on several
// read connections at once (fetchPagePieces), each share with its
// direct-link keys. Totals come from
// owner_stats when nothing but owner and kind filter, from the page itself
// when it holds every match (pageHoldsEveryMatch), and from a covered count
// otherwise: a search that matches nothing, or less than a page, reads the
// search index once. A query naming no owner, or a kind other than "" and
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

	// The page's ids and its rows are read in transactions of their own, so
	// every share of a page can be deleted between the two. A page that
	// names shares and holds none is read again: an empty page means there
	// is nothing after the cursor, to every caller that walks the listing.
	var ids []string
	var lastCreated int64
	var whole bool
	for try := 0; ; try++ {
		page, ids, lastCreated, whole = ListPage{}, nil, 0, false
		ranged := false
		if name != "" && inbox == 0 && inSearchWindow(q.Offset, q.Limit) {
			splits, err := db.searchSplits(q.Owner)
			if err != nil {
				return ListPage{}, err
			}
			if len(splits) > 0 {
				ranged = true
				after := searchAfter{set: q.After != "", created: afterCreated, id: afterID}
				if ids, lastCreated, page.Total, page.TotalBytes, err = db.searchRanges(q, name, splits, after); err != nil {
					return ListPage{}, err
				}
			}
		}
		if !ranged {
			err = db.listOnePass(q, name, inbox, afterCreated, afterID, &page, &ids, &lastCreated, &whole)
		}
		if err != nil {
			return ListPage{}, err
		}
		if db.afterPageIDs != nil {
			db.afterPageIDs()
		}
		if page.Shares, err = db.fetchPagePieces(ids, q.MaxFiles, q.MaxPageFiles); err != nil {
			return ListPage{}, err
		}
		if len(page.Shares) > 0 || len(ids) == 0 {
			break
		}
		if try == listRereads {
			return ListPage{}, errors.New("list: every share of the page was deleted while it was read")
		}
	}
	if whole {
		page.Total = len(page.Shares)
		for _, d := range page.Shares {
			page.TotalBytes += d.Bytes
		}
	}
	if len(ids) == q.Limit {
		page.NextCursor = strconv.FormatInt(lastCreated, 10) + ":" + ids[len(ids)-1]
	}
	return page, nil
}

// listOnePass reads a page's ids and totals in one read transaction, one
// pass over the index for the ids and, when the totals are neither the
// owner's counters nor the page itself (whole), one more for them.
func (db *DB) listOnePass(q ListQuery, name string, inbox int, afterCreated int64, afterID string,
	page *ListPage, ids *[]string, lastCreated *int64, whole *bool) error {
	return db.read(func(tx *sql.Tx) error {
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

		// Page ids, each with the creation time the cursor after it carries.
		idQ := listIDsSQL(index, cond)
		idArgs := append(append([]any{}, args...), q.Limit)
		if q.After == "" && q.Offset > 0 {
			idQ += ` OFFSET ?`
			idArgs = append(idArgs, q.Offset)
		}
		rows, err := tx.Query(idQ, idArgs...)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var id string
			if err := rows.Scan(&id, lastCreated); err != nil {
				return err
			}
			*ids = append(*ids, id)
			return nil
		})
		if err != nil {
			return err
		}

		// Total and bytes.
		switch {
		case name == "" && inbox == 0:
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
		case pageHoldsEveryMatch(q, len(*ids)):
			*whole = true
		default:
			if err := tx.QueryRow(listCountSQL(index, countCond), countArgs...).Scan(&page.Total, &page.TotalBytes); err != nil {
				return err
			}
		}
		return nil
	})
}

// A name search of a large account is read in ranges of the name, several
// at once. The search matches a substring anywhere in the name, which no
// index order answers, so it reads the account's whole range of the search
// index: split by name into searchRangeCount ranges, searchReaders of them
// are read at a time, each on a read connection of its own, so a search
// whose index pages are not in memory reads the disk several pages at once.
const (
	// searchRangeCount is how many ranges the account's names are cut into,
	// and searchSamples how many names the cuts are chosen among.
	searchRangeCount = 16
	searchSamples    = 64
	// searchReaders is how many ranges one search reads at once, each a
	// piece (readPieces), so every search together with every listing holds
	// pieceConns read connections at most.
	searchReaders = 8
	// searchWindowMax is the offset plus limit up to which a search is read
	// in ranges: every range answers its own first offset+limit matches.
	searchWindowMax = 4000
)

// searchSplitShares is the account size from which a search is read in
// ranges; a smaller account's range is read in one pass. A variable so a
// test can lower it.
var searchSplitShares = 50000

// searchSplits answers the names owner's shares are cut at for a search in
// ranges, in order and each once, or none when the account is under
// searchSplitShares. The cuts are every few of searchSamples names, sorted:
// the names of the shares created at evenly spaced times between the
// account's oldest and newest share, each one seek of the creation index. A
// cut only has to divide the work: a range holds every name from its cut up
// to the next, so uneven ranges answer the same rows as even ones.
func (db *DB) searchSplits(owner string) (splits []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		var shares int
		err := tx.QueryRow(`SELECT coalesce(shares,0) FROM owner_stats WHERE owner = ?`, owner).Scan(&shares)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && shares < searchSplitShares) {
			return nil
		}
		if err != nil {
			return err
		}
		edge := func(dir string) (at int64, err error) {
			err = tx.QueryRow(`SELECT created_at FROM shares INDEXED BY shares_owner_created
				WHERE owner = ? AND inbox = 0 ORDER BY created_at `+dir+`, id `+dir+` LIMIT 1`, owner).Scan(&at)
			return at, err
		}
		newest, err := edge("DESC")
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		oldest, err := edge("ASC")
		if err != nil {
			return err
		}
		stmt, err := tx.Prepare(`SELECT name_lower FROM shares INDEXED BY shares_owner_created
			WHERE owner = ? AND inbox = 0 AND created_at <= ? ORDER BY created_at DESC, id DESC LIMIT 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		names := make([]string, 0, searchSamples)
		step := (newest - oldest) / searchSamples
		for i := range searchSamples {
			var n string
			err := stmt.QueryRow(owner, oldest+step*int64(i)+step/2).Scan(&n)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			names = append(names, n)
		}
		slices.Sort(names)
		every := max(len(names)/searchRangeCount, 1)
		for i := every; i < len(names); i += every {
			splits = append(splits, names[i])
		}
		splits = slices.Compact(splits)
		return nil
	})
	return splits, err
}

// searchAfter is a search page's cursor: the creation time and id its rows
// come after, when set.
type searchAfter struct {
	set     bool
	created int64
	id      string
}

// listRereads is how many times List reads again a page whose every share
// was deleted between its ids and its rows.
const listRereads = 8

// inSearchWindow reports whether a search's offset and limit are within what
// is read in ranges.
func inSearchWindow(offset, limit int) bool {
	return offset >= 0 && limit >= 0 && offset <= searchWindowMax && limit <= searchWindowMax && offset+limit <= searchWindowMax
}

// searchRanges answers a name search's page ids, the creation time of the
// last, and the totals over every match, reading the ranges splits cut the
// account's names into searchReaders at a time. Each range answers its own
// newest q.Offset+q.Limit matches after the cursor, with their bytes, and
// its count and bytes over every match: from those rows when they are all
// the range holds (no cursor, and fewer than it was asked for), so a range
// with few matches is read once, and from one more pass otherwise. The
// ranges' rows are merged newest first and the page cut from them. Each
// range is a read transaction of its own, so the totals can be a write
// apart from the rows, and a share renamed from a range already read into
// one not yet read is found in both: it is answered once.
func (db *DB) searchRanges(q ListQuery, name string, splits []string, after searchAfter) (ids []string, lastCreated int64, total int, totalBytes int64, err error) {
	type row struct {
		id      string
		created int64
	}
	type answer struct {
		rows  []row
		total int
		bytes int64
	}
	window := q.Offset + q.Limit
	if after.set {
		window = q.Limit
	}
	answers := make([]answer, len(splits)+1)
	err = db.readPieces(len(answers), searchReaders, func(tx *sql.Tx, p int) error {
		cond := "inbox = 0 AND owner = ?"
		args := []any{q.Owner}
		if p > 0 {
			cond += " AND name_lower >= ?"
			args = append(args, splits[p-1])
		}
		if p < len(splits) {
			cond += " AND name_lower < ?"
			args = append(args, splits[p])
		}
		cond += " AND instr(name_lower, ?) > 0"
		args = append(args, name)
		countCond, countArgs := cond, slices.Clone(args)
		if after.set {
			cond += " AND (created_at, id) < (?, ?)"
			args = append(args, after.created, after.id)
		}
		a := &answers[p]
		rows, err := tx.Query(`SELECT id, created_at, bytes FROM shares INDEXED BY `+searchIndex+` WHERE `+cond+
			` ORDER BY created_at DESC, id DESC LIMIT ?`, append(args, window)...)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var r row
			var bytes int64
			if err := rows.Scan(&r.id, &r.created, &bytes); err != nil {
				return err
			}
			a.rows = append(a.rows, r)
			a.total++
			a.bytes += bytes
			return nil
		})
		if err != nil || (!after.set && len(a.rows) < window) {
			return err
		}
		return tx.QueryRow(listCountSQL(searchIndex, countCond), countArgs...).Scan(&a.total, &a.bytes)
	})
	if err != nil {
		return nil, 0, 0, 0, err
	}
	var merged []row
	for _, a := range answers {
		merged = append(merged, a.rows...)
		total += a.total
		totalBytes += a.bytes
	}
	slices.SortFunc(merged, func(a, b row) int {
		if c := cmp.Compare(b.created, a.created); c != 0 {
			return c
		}
		return cmp.Compare(b.id, a.id)
	})
	merged = slices.CompactFunc(merged, func(a, b row) bool { return a.id == b.id })
	if !after.set {
		merged = merged[min(q.Offset, len(merged)):]
	}
	merged = merged[:min(q.Limit, len(merged))]
	for _, r := range merged {
		ids = append(ids, r.id)
		lastCreated = r.created
	}
	return ids, lastCreated, total, totalBytes, nil
}

// pageHoldsEveryMatch reports whether a page of rows shares is the filter's
// whole answer: it starts at the first match (no cursor, no offset) and came
// back short of its limit, so its rows are the total and their bytes the
// total bytes. q.Limit is the limit List applied.
func pageHoldsEveryMatch(q ListQuery, rows int) bool {
	return q.After == "" && q.Offset <= 0 && rows < q.Limit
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

// fetchPage reads a whole listing page in one read transaction: the share
// rows (fetchRows), each share's files window (planWindows) and what hangs
// off the shares (fetchChildren). Every read is limited to the rows the page
// displays, so a share of 100,000 files costs its window and not its file
// count. maxFiles <= 0 reads every file of every share and ignores
// pageFiles. Shares come back in the order the index handed the ids over, and
// an id naming no share is absent.
func fetchPage(tx *sql.Tx, ids []string, maxFiles, pageFiles int) ([]Share, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	order, err := fetchRows(tx, ids)
	if err != nil {
		return nil, err
	}
	if err := fetchChildren(tx, order, planWindows(order, maxFiles, pageFiles), false); err != nil {
		return nil, err
	}
	return sharesOut(order, maxFiles), nil
}

// fetchRows reads the share rows ids name, one query driving json_each()
// over the id set and seeking the primary key, in the order of ids; an id
// naming no share is absent.
func fetchRows(tx *sql.Tx, ids []string) ([]*Share, error) {
	byID := make(map[string]*Share, len(ids))
	rows, err := tx.Query(`SELECT `+qualify("d", shareCols)+` FROM json_each(?) j JOIN shares d ON d.id = j.value`, idSet(ids))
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
			delete(byID, id)
		}
	}
	return order, nil
}

// planWindows answers each share's files window, by position in order: what
// the row cap allows within what the page budget has left, 0 for a share
// that shows no file. The files counter says how much of its window a share
// fills, so the whole page's windows are known before a file is read; a
// share's files are skipped outright when its counter is zero (files_ai and
// files_ad keep that counter in the same statement as every insert and
// delete of a files row). An uncapped read (maxFiles <= 0) has no budget:
// its window is a LIMIT of -1, which SQLite reads as no limit at all.
func planWindows(order []*Share, maxFiles, pageFiles int) []int {
	windows := make([]int, len(order))
	budget := pageFiles
	for i, d := range order {
		if maxFiles <= 0 {
			if d.FileCount > 0 {
				windows[i] = -1
			}
			continue
		}
		n := min(maxFiles, budget)
		take := min(n, d.FileCount)
		budget -= take
		if take > 0 {
			windows[i] = n
		}
	}
	return windows
}

// fetchChildren fills what hangs off the shares of order, each batched query
// driving json_each() over their ids and seeking the child table's primary
// key (the folders, the scheduled rows, the sources and, with keys, every
// direct-link key, which leaves a non-nil FileKeys on each share), plus one
// bounded read per share whose window (windows, by position) is not zero.
func fetchChildren(tx *sql.Tx, order []*Share, windows []int, keys bool) error {
	if len(order) == 0 {
		return nil
	}
	ids := make([]string, len(order))
	byID := make(map[string]*Share, len(order))
	for i, d := range order {
		ids[i] = d.ID
		byID[d.ID] = d
	}
	set := idSet(ids)
	var stmt *sql.Stmt
	for i, d := range order {
		if windows[i] == 0 {
			continue
		}
		if stmt == nil {
			// One prepared seek per share down the (share_id, path) primary
			// key, stopped at the window: the share's own file count never
			// enters it.
			var err error
			if stmt, err = tx.Prepare(`SELECT ` + fileCols + ` FROM files WHERE share_id = ? ORDER BY path LIMIT ?`); err != nil {
				return err
			}
			defer stmt.Close()
		}
		rows, err := stmt.Query(d.ID, windows[i])
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			f, err := scanFileRow(rows)
			if err != nil {
				return err
			}
			d.Files = append(d.Files, f)
			return nil
		})
		if err != nil {
			return err
		}
	}

	rows, err := tx.Query(`SELECT fo.share_id, fo.path FROM json_each(?) j JOIN folders fo ON fo.share_id = j.value
		ORDER BY fo.share_id, fo.path`, set)
	if err != nil {
		return err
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
		return err
	}

	rows, err = tx.Query(`SELECT `+qualify("s", scheduledCols)+`, s.share_id FROM json_each(?) j
		JOIN scheduled s ON s.share_id = j.value ORDER BY s.share_id, s.kind`, set)
	if err != nil {
		return err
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
		return err
	}

	rows, err = tx.Query(`SELECT `+sourceCols+`, s.share_id FROM json_each(?) j
		JOIN share_sources s ON s.share_id = j.value ORDER BY s.share_id, s.position`, set)
	if err != nil {
		return err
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
		return err
	}
	if !keys {
		return nil
	}
	for _, d := range order {
		d.FileKeys = map[string]string{}
	}
	rows, err = tx.Query(`SELECT fl.share_id, fl.slug, fl.file_key FROM json_each(?) j
		JOIN file_links fl INDEXED BY file_links_file ON fl.share_id = j.value`, set)
	if err != nil {
		return err
	}
	return eachRow(rows, func() error {
		var id, slug, key string
		if err := rows.Scan(&id, &slug, &key); err != nil {
			return err
		}
		if d := byID[id]; d != nil {
			d.FileKeys[slug] = key
		}
		return nil
	})
}

// sharesOut copies the shares of order out, each marked truncated when its
// files window held less than its files counter says it has.
func sharesOut(order []*Share, maxFiles int) []Share {
	out := make([]Share, 0, len(order))
	for _, d := range order {
		d.Truncated = maxFiles > 0 && d.FileCount > len(d.Files)
		out = append(out, *d)
	}
	return out
}

// pieceRows is how many shares one piece of a page read in pieces holds, and
// pieceReaders how many pieces of one page are read at once. A piece is a
// read transaction of its own on a pooled read connection, so a page's cold
// disk reads run several at a time; every piece waits for one of the
// pieceConns slots first (readPieces), never in the pool's own queue, where
// the short reads wait.
const (
	pieceRows    = 64
	pieceReaders = 4
)

// fetchPagePieces reads the page fetchPage reads, with every share's
// direct-link keys (Share.FileKeys), in pieces of pieceRows shares,
// pieceReaders of them at once, each piece one read transaction: a share and
// what hangs off it are read together, and two pieces may see the database a
// write apart, which the change journal carries to a client as it carries a
// write between two pages. A page of one piece is one transaction. When the
// page's file budget can run out before its last share (ids times maxFiles is
// over pageFiles), the windows need every share's files counter first, so the
// rows are read in pieces and the windows planned from their counters; each
// piece then reads its rows again with what hangs off them, so a row and its
// files are still one moment's, and a share deleted since is left out.
func (db *DB) fetchPagePieces(ids []string, maxFiles, pageFiles int) ([]Share, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	pieces := (len(ids) + pieceRows - 1) / pieceRows
	bounds := func(p int) (lo, hi int) { return p * pieceRows, min((p+1)*pieceRows, len(ids)) }
	rows := make([][]*Share, pieces)
	if maxFiles <= 0 || len(ids)*maxFiles <= pageFiles {
		err := db.readPieces(pieces, pieceReaders, func(tx *sql.Tx, p int) error {
			lo, hi := bounds(p)
			order, err := fetchRows(tx, ids[lo:hi])
			if err != nil {
				return err
			}
			rows[p] = order
			return fetchChildren(tx, order, planWindows(order, maxFiles, maxFiles*len(order)), true)
		})
		if err != nil {
			return nil, err
		}
		return sharesOut(slices.Concat(rows...), maxFiles), nil
	}
	err := db.readPieces(pieces, pieceReaders, func(tx *sql.Tx, p int) (err error) {
		lo, hi := bounds(p)
		rows[p], err = fetchRows(tx, ids[lo:hi])
		return err
	})
	if err != nil {
		return nil, err
	}
	planned := slices.Concat(rows...)
	windows := planWindows(planned, maxFiles, pageFiles)
	pieces = (len(planned) + pieceRows - 1) / pieceRows
	rows = make([][]*Share, pieces)
	err = db.readPieces(pieces, pieceReaders, func(tx *sql.Tx, p int) error {
		lo, hi := p*pieceRows, min((p+1)*pieceRows, len(planned))
		ids := make([]string, 0, hi-lo)
		window := make(map[string]int, hi-lo)
		for i, d := range planned[lo:hi] {
			ids = append(ids, d.ID)
			window[d.ID] = windows[lo+i]
		}
		order, err := fetchRows(tx, ids)
		if err != nil {
			return err
		}
		held := make([]int, len(order))
		for i, d := range order {
			held[i] = window[d.ID]
		}
		rows[p] = order
		return fetchChildren(tx, order, held, true)
	})
	if err != nil {
		return nil, err
	}
	return sharesOut(slices.Concat(rows...), maxFiles), nil
}

// readPieces runs fn for each piece 0..pieces-1, each in a read transaction
// of its own, readers at a time, and answers the first error; a piece not
// yet started when one fails is not run. Each piece holds one of the
// database's pieceConns slots while it reads.
func (db *DB) readPieces(pieces, readers int, fn func(tx *sql.Tx, piece int) error) error {
	if pieces == 1 {
		return db.read(func(tx *sql.Tx) error { return fn(tx, 0) })
	}
	var (
		next     atomic.Int64
		failed   atomic.Bool
		wg       sync.WaitGroup
		mu       sync.Mutex
		first    error
		panicked any
	)
	for range min(readers, pieces) {
		wg.Go(func() {
			// A panic in a piece is raised again on the caller's goroutine,
			// where a request's recovery answers it; left here it would end
			// the process.
			defer func() {
				if r := recover(); r != nil {
					failed.Store(true)
					mu.Lock()
					if panicked == nil {
						panicked = fmt.Sprintf("%v\n%s", r, debug.Stack())
					}
					mu.Unlock()
				}
			}()
			for !failed.Load() {
				p := int(next.Add(1)) - 1
				if p >= pieces {
					return
				}
				err := db.readPiece(func(tx *sql.Tx) error { return fn(tx, p) })
				if err != nil {
					failed.Store(true)
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
					return
				}
			}
		})
	}
	wg.Wait()
	if panicked != nil {
		panic(panicked)
	}
	return first
}

// readPiece is read holding one of the piece slots, which it gives back
// however fn ends.
func (db *DB) readPiece(fn func(tx *sql.Tx) error) error {
	db.pieceSlots <- struct{}{}
	defer func() { <-db.pieceSlots }()
	return db.read(fn)
}
