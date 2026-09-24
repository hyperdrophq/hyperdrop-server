package api

import (
	"errors"
	"net/http"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// dbErrStatus maps a metadb or sharefs error onto the status, the
// machine-readable code and the message a route reports. One table, so the
// single-file upload, the batch upload and every edit answer alike.
func dbErrStatus(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, metadb.ErrNotFound), errors.Is(err, sharefs.ErrNotFound):
		return http.StatusNotFound, "not-found", "share not found"
	case errors.Is(err, metadb.ErrQuota):
		return http.StatusInsufficientStorage, "quota", err.Error()
	case errors.Is(err, metadb.ErrInboxFull):
		return http.StatusRequestEntityTooLarge, "receive-full", err.Error()
	case errors.Is(err, metadb.ErrPathTaken):
		return http.StatusBadRequest, "path-taken", err.Error()
	case errors.Is(err, metadb.ErrTooManyFolders):
		return http.StatusBadRequest, "too-many-folders", "this share holds as many folders as it can"
	case errors.Is(err, metadb.ErrFolderNotEmpty):
		return http.StatusConflict, "not-empty", "the folder still holds files"
	case errors.Is(err, metadb.ErrIntoItself):
		return http.StatusBadRequest, "into-itself", "a folder cannot move into itself"
	case errors.Is(err, metadb.ErrMovePending):
		return http.StatusConflict, "share-incomplete", "a file still uploading cannot be moved"
	case errors.Is(err, metadb.ErrNotASource):
		return http.StatusBadRequest, "not-a-source", err.Error()
	case errors.Is(err, metadb.ErrLinkedFilterTooBig):
		return http.StatusRequestEntityTooLarge, "linked-filter-too-big", err.Error()
	case errors.Is(err, metadb.ErrTextShare):
		return http.StatusConflict, "text-share", err.Error()
	case errors.Is(err, metadb.ErrConflict):
		return http.StatusConflict, "conflict", err.Error()
	case errors.Is(err, metadb.ErrBadRequest), errors.Is(err, sharefs.ErrBadRequest):
		return http.StatusBadRequest, "", err.Error()
	case errors.Is(err, sharefs.ErrDiskFull), errors.Is(err, sharefs.ErrNoSpace):
		return http.StatusInsufficientStorage, "no-space", err.Error()
	case errors.Is(err, sharefs.ErrReadOnly):
		return http.StatusConflict, "read-only", err.Error()
	default:
		return http.StatusInternalServerError, "", err.Error()
	}
}

// writeDBError answers a metadb or sharefs error through dbErrStatus.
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
