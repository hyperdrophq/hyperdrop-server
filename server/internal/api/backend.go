package api

import (
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// Backend is what the API serves from: rows, bytes, and the server folders
// linked drops may point at.
type Backend struct {
	DB    *metadb.DB
	FS    *dropfs.FS
	Roots *linked.Roots // nil disables linked drops
}
