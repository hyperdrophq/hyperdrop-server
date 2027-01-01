package serversig

import (
	"context"
	"errors"
	"testing"
	"time"

	"hyperdrop/core/pqsig"
)

func TestFetchMLDSA(t *testing.T) {
	fetchTimeout = 20 * time.Millisecond
	t.Cleanup(func() { fetchTimeout = 30 * time.Second })
	stopped, stop := context.WithCancel(context.Background())
	stop()
	stall := func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	good := pqsig.File(make([]byte, pqsig.SignatureSize))
	for _, c := range []struct {
		name  string
		ctx   context.Context
		fetch func(context.Context) ([]byte, error)
		raw   int
		want  error
	}{
		{"good", t.Context(), func(context.Context) ([]byte, error) { return good, nil }, pqsig.SignatureSize, nil},
		{"a failed download", t.Context(), func(context.Context) ([]byte, error) { return nil, errors.New("404") }, 0, nil},
		{"a stalled download", t.Context(), stall, 0, nil},
		{"an empty file", t.Context(), func(context.Context) ([]byte, error) { return nil, nil }, 0, pqsig.ErrMalformed},
		{"a caller that stopped", stopped, stall, 0, context.Canceled},
	} {
		raw, err := FetchMLDSA(c.ctx, "a.zip", c.fetch)
		if len(raw) != c.raw || !errors.Is(err, c.want) {
			t.Errorf("%s: %d bytes, %v; want %d, %v", c.name, len(raw), err, c.raw, c.want)
		}
	}
}
