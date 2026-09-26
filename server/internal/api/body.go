package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/klauspost/compress/zstd"
)

// headerInt reads a non-negative integer header, answering 0 and true when
// the header is absent. On a malformed value it has already written the 400.
func headerInt(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	v := r.Header.Get(name)
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		writeError(w, http.StatusBadRequest, "invalid "+name)
		return 0, false
	}
	return n, true
}

// decodeBody returns the request body, transparently zstd-decoded, and reports
// whether it was decoded: a decoded stream's Content-Length describes the WIRE
// bytes, so callers that care about the original length must discard it. The
// returned cleanup MUST be called; it returns the pooled decoder. On an error
// it has already written the response.
//
// Every route that accepts an encoded body goes through this, so the pool
// lifetime (that Reset(nil) before putting it back, which otherwise leaves a
// pooled decoder holding a reference to a finished request body) has exactly
// one implementation.
func decodeBody(w http.ResponseWriter, r *http.Request) (body io.Reader, cleanup func(), decoded bool, err error) {
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "", "identity":
		return r.Body, func() {}, false, nil
	case "zstd":
		zr := zstdDecoders.Get().(*zstd.Decoder)
		if err := zr.Reset(r.Body); err != nil {
			zstdDecoders.Put(zr)
			writeError(w, http.StatusBadRequest, "invalid zstd stream")
			return nil, nil, false, err
		}
		return zstdBody{zr}, func() {
			zr.Reset(nil) // drop the request-body reference before pooling
			zstdDecoders.Put(zr)
		}, true, nil
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported Content-Encoding "+enc)
		return nil, nil, false, errors.New("unsupported encoding")
	}
}
