package api

import (
	"errors"
	"net/http"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
)

// dbErrStatus maps a metadb or dropfs error onto the status, the
// machine-readable code and the message a route reports. One table, so the
// single-file upload, the batch upload and every edit answer alike.
func dbErrStatus(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, metadb.ErrNotFound), errors.Is(err, dropfs.ErrNotFound):
		return http.StatusNotFound, "not-found", "drop not found"
	case errors.Is(err, metadb.ErrQuota):
		return http.StatusInsufficientStorage, "quota", err.Error()
	case errors.Is(err, metadb.ErrDropTooBig):
		return http.StatusRequestEntityTooLarge, "drop-too-big", err.Error()
	case errors.Is(err, metadb.ErrCatchFull):
		return http.StatusRequestEntityTooLarge, "catch-full", err.Error()
	case errors.Is(err, metadb.ErrPathTaken):
		return http.StatusBadRequest, "path-taken", err.Error()
	case errors.Is(err, metadb.ErrTooManyFolders):
		return http.StatusBadRequest, "too-many-folders", "this drop holds as many folders as it can"
	case errors.Is(err, metadb.ErrFolderNotEmpty):
		return http.StatusConflict, "not-empty", "the folder still holds files"
	case errors.Is(err, metadb.ErrIntoItself):
		return http.StatusBadRequest, "into-itself", "a folder cannot move into itself"
	case errors.Is(err, metadb.ErrMovePending):
		return http.StatusConflict, "drop-incomplete", "a file still uploading cannot be moved"
	case errors.Is(err, metadb.ErrNotASource):
		return http.StatusBadRequest, "not-a-source", err.Error()
	case errors.Is(err, metadb.ErrLinkedFilterTooBig):
		return http.StatusRequestEntityTooLarge, "linked-filter-too-big", err.Error()
	case errors.Is(err, metadb.ErrTextDrop):
		return http.StatusConflict, "text-drop", err.Error()
	case errors.Is(err, metadb.ErrConflict):
		return http.StatusConflict, "conflict", err.Error()
	case errors.Is(err, metadb.ErrBadRequest), errors.Is(err, dropfs.ErrBadRequest):
		return http.StatusBadRequest, "", err.Error()
	case errors.Is(err, dropfs.ErrDiskFull), errors.Is(err, dropfs.ErrNoSpace):
		return http.StatusInsufficientStorage, "no-space", err.Error()
	case errors.Is(err, dropfs.ErrReadOnly):
		return http.StatusConflict, "read-only", err.Error()
	default:
		return http.StatusInternalServerError, "", err.Error()
	}
}

// writeDBError answers a metadb or dropfs error through dbErrStatus.
func writeDBError(w http.ResponseWriter, err error) {
	status, code, msg := dbErrStatus(err)
	writeRefusal(w, status, code, msg)
}

// writeRefusal answers a status, a machine-readable code and a message a
// handler has already worked out, with or without the code.
func writeRefusal(w http.ResponseWriter, status int, code, msg string) {
	if code != "" {
		writeErrorCode(w, status, code, msg)
		return
	}
	writeError(w, status, msg)
}
