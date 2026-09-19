package metadb

import (
	"database/sql"
	"time"
)

// Times are stored as unix nanoseconds UTC. A nil *time.Time is NULL.

func toNS(t time.Time) int64 { return t.UTC().UnixNano() }

func toNSPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return toNS(*t)
}

func fromNS(ns int64) time.Time { return time.Unix(0, ns).UTC() }

func fromNSPtr(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromNS(v.Int64)
	return &t
}

// secs truncates to whole seconds, the granularity account records use.
func secs(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }
