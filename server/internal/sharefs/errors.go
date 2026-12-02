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
	ErrTooLarge   = errors.New("thumbnail larger than its file allows")
	ErrNoPoster   = errors.New("no poster")
	// ErrClosing refuses a publish opened after CloseRecord: the server is
	// stopping.
	ErrClosing = errors.New("the server is stopping")
	// ErrNotDurable refuses a commit's row because a sync its bytes needed
	// failed: the bytes stand at their path under a row still pending,
	// which the retry overwrites and the stalled sweep removes.
	ErrNotDurable = errors.New("the stored file could not be made durable")
	// ErrShortBody refuses a whole body that is not the size its writer
	// declared.
	ErrShortBody = fmt.Errorf("%w: body shorter than declared", ErrBadRequest)
)
