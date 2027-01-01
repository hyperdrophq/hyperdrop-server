package serverrelease

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"testing"

	"hyperdrop/core/serversig"
)

// A release binary's gzip bytes come from the download host. CheckSignature
// accepts only bytes that decompress, within its bound, to exactly the binary
// the signature names.
func FuzzCheckSignature(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	keys := []string{base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	raw := bytes.Repeat([]byte("a server binary\n"), 64)
	sig, err := serversig.Sign(key, "1.8.1", "amd64", raw)
	if err != nil {
		f.Fatal(err)
	}
	pack := func(b []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(b)
		zw.Close()
		return buf.Bytes()
	}
	const maxRaw = 4096
	good := pack(raw)
	f.Add(good)
	f.Add(good[:len(good)-4])
	f.Add(append(bytes.Clone(good), good...))
	f.Add(pack(append(bytes.Clone(raw), 'x')))
	f.Add(pack(bytes.Repeat([]byte{0}, 1<<20)))
	f.Add([]byte("not gzip"))
	f.Fuzz(func(t *testing.T, gz []byte) {
		if CheckSignature("hyperdrop-server.gz", gz, sig, "1.8.1", "amd64", keys, maxRaw) != nil {
			return
		}
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			t.Fatalf("accepted bytes that are not gzip: %v", err)
		}
		got, err := io.ReadAll(io.LimitReader(zr, maxRaw+1))
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("accepted bytes that decompress to %d bytes (%v), not the %d signed", len(got), err, len(raw))
		}
	})
}
