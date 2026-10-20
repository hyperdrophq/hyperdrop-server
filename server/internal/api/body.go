package api

import (
	"errors"
	"io"
	"net/http"

	"github.com/klauspost/compress/zstd"
)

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

// decodeOptionalJSONBody is decodeJSONBody for a route whose body may be
// absent: an empty body leaves dst as it is and reports true.
func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err == nil && len(data) > 0 {
		err = decodeRequest(data, dst)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, badJSONMessage(err))
		return false
	}
	return true
}
