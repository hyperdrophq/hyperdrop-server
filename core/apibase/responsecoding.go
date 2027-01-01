package apibase

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// AcceptedCodings is what a JSON call offers the server. Naming the codings
// here turns off net/http's own gzip handling, so decodedBody undoes
// whichever one the answer carries.
const AcceptedCodings = "zstd, gzip"

// responseWindow bounds the window a zstd answer may declare, and with it
// the memory one decoder holds.
const responseWindow = 8 << 20

var responseDecoders = sync.Pool{New: func() any {
	zr, _ := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(responseWindow))
	return zr
}}

// decodedBody answers resp's body with its content coding undone, and what
// to call when the body has been read. The caller still closes resp.Body.
func decodedBody(resp *http.Response) (io.Reader, func(), error) {
	switch coding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))); coding {
	case "", "identity":
		return resp.Body, func() {}, nil
	case "zstd":
		zr := responseDecoders.Get().(*zstd.Decoder)
		if err := zr.Reset(resp.Body); err != nil {
			responseDecoders.Put(zr)
			return nil, nil, err
		}
		return zr, func() {
			_ = zr.Reset(nil)
			responseDecoders.Put(zr)
		}, nil
	case "gzip":
		gr, err := gzip.NewReader(resp.Body)
		if err == io.EOF {
			// No body at all, whatever its label says.
			return resp.Body, func() {}, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("malformed server response: %w", err)
		}
		return gr, func() { gr.Close() }, nil
	default:
		return nil, nil, fmt.Errorf("the server answered in a coding this client did not offer (%q)", coding)
	}
}
