package sharefs

import (
	"errors"
	"fmt"
)

var (
	ErrNotFound   = errors.New("not found")
	ErrBadRequest = errors.New("bad request")
	ErrBadPath    = fmt.Errorf("%w: invalid path", ErrBadRequest)
	ErrDiskFull   = errors.New("disk full")
	ErrNoSpace    = errors.New("not enough space on the server")
	ErrNoThumb    = errors.New("no thumbnail")
	ErrNoPoster   = errors.New("no poster")
)

// OffsetError rejects a resumable append whose offset does not match the
// staged bytes; Offset is what the server has, so the client re-syncs.
type OffsetError struct{ Offset int64 }

func (e *OffsetError) Error() string {
	return fmt.Sprintf("offset mismatch: server has %d bytes", e.Offset)
}
