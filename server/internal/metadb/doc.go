// Package metadb is the server's metadata store.
//
// One SQLite file, <data>/hyperdrop.db, holds shares, files, accounts, tokens,
// second-factor state, scheduled changes, linked-share sources and filters,
// gallery metadata and the change journal. This is the only package that
// contains SQL or imports the driver.
//
// Every exported method is exactly one transaction. Writes go through a
// single connection that takes the write lock at BEGIN; reads use a pool
// and see one snapshot per call. A method that changes what a client can
// observe inserts its own row in `changes` and wakes Subscribe channels
// after the commit. Counters (shares.bytes, shares.committed, shares.files,
// owner_stats) are kept by triggers, never by Go code.
//
// The package does no disk I/O beyond the database. Bytes live under the
// share's directory and are the file layer's business; the ordering between
// a row and its file (row first on create, rename then row on commit, rows
// then directory on delete) is the caller's contract and is documented in
// the design notes
package metadb
