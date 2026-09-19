// External test package: the client is exercised against the REAL destination
// handler, and api imports migrate, so this cannot live in package migrate.
// A fake destination would only prove the client agrees with itself.
package migrate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

const testVersion = "1.1.0"

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// destination starts a real HyperDrop API on a temp volume and returns its base
// URL, an admin bearer token and its data schema.
func destination(t *testing.T) (string, string, int) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PrepareSchema(); err != nil {
		t.Fatal(err)
	}
	um, err := users.Load(filepath.Join(dir, "users"))
	if err != nil {
		t.Fatal(err)
	}
	if err := um.EnsureAdmin("", "test-admin-password"); err != nil {
		t.Fatal(err)
	}
	// The API authenticates against the metadata database, which a 2.x
	// volume refuses, so it opens in a directory of its own.
	backendDir := t.TempDir()
	db, err := metadb.Open(backendDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.EnsureAdmin("", "test-admin-password"); err != nil {
		t.Fatal(err)
	}
	fs, err := dropfs.Open(backendDir)
	if err != nil {
		t.Fatal(err)
	}
	token, err := db.MintToken(metadb.DefaultAdminName, "test")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewWithMigration(api.Backend{DB: db, FS: fs}, testVersion, nil, nil, api.Deployment{DataDir: dir}))
	t.Cleanup(srv.Close)
	schema, err := st.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	return srv.URL, token, schema
}

func TestClientRoundTripsBlobsAndDrops(t *testing.T) {
	url, adminToken, schema := destination(t)
	c := migrate.NewClient(url, adminToken)
	ctx := context.Background()

	if err := c.OpenSession(ctx, "srcserverid01", testVersion, schema, 0, 0); err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	payload := []byte("client round trip")
	h := hashOf(payload)

	missing, err := c.MissingBlobs(ctx, []string{h})
	if err != nil || len(missing) != 1 {
		t.Fatalf("MissingBlobs = %v, %v", missing, err)
	}
	if err := c.PutBlob(ctx, h, bytes.NewReader(payload), 0, int64(len(payload))); err != nil {
		t.Fatalf("PutBlob: %v", err)
	}
	if missing, err = c.MissingBlobs(ctx, []string{h}); err != nil || len(missing) != 0 {
		t.Fatalf("after PutBlob, MissingBlobs = %v, %v", missing, err)
	}

	sh := store.Drop{ID: "aB3kD9xQm2", Name: "n", Owner: "admin", CreatedAt: time.Now(),
		Files: []store.FileEntry{{Path: "a.bin", Size: int64(len(payload)), Slug: "s1", SHA256: h}}}
	stillMissing, err := c.PutDrop(ctx, sh)
	if err != nil || len(stillMissing) != 0 {
		t.Fatalf("PutDrop = %v, %v", stillMissing, err)
	}

	fps, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fps["aB3kD9xQm2"]; !ok {
		t.Fatalf("destination state missing the drop: %v", fps)
	}
}

func TestClientSurfacesMissingHashesFromPutDrop(t *testing.T) {
	url, adminToken, schema := destination(t)
	c := migrate.NewClient(url, adminToken)
	ctx := context.Background()
	if err := c.OpenSession(ctx, "srcserverid01", testVersion, schema, 0, 0); err != nil {
		t.Fatal(err)
	}
	h := hashOf([]byte("never uploaded"))
	sh := store.Drop{ID: "aB3kD9xQm2", Name: "n", Owner: "admin", CreatedAt: time.Now(),
		Files: []store.FileEntry{{Path: "a.bin", Size: 4, Slug: "s1", SHA256: h}}}

	missing, err := c.PutDrop(ctx, sh)
	if err != nil {
		t.Fatalf("PutDrop returned an error instead of the missing list: %v", err)
	}
	if len(missing) != 1 || missing[0] != h {
		t.Fatalf("missing = %v, want [%s]", missing, h)
	}
}

func TestClientResumesAPartialBlob(t *testing.T) {
	url, adminToken, schema := destination(t)
	c := migrate.NewClient(url, adminToken)
	ctx := context.Background()
	if err := c.OpenSession(ctx, "srcserverid01", testVersion, schema, 0, 0); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("r"), 5000)
	h := hashOf(payload)
	total := int64(len(payload))

	if err := c.PutBlob(ctx, h, bytes.NewReader(payload[:2000]), 0, total); err != nil {
		t.Fatal(err)
	}
	if err := c.PutBlob(ctx, h, bytes.NewReader(payload[2000:]), 2000, total); err != nil {
		t.Fatal(err)
	}
	missing, err := c.MissingBlobs(ctx, []string{h})
	if err != nil || len(missing) != 0 {
		t.Fatalf("resumed blob still missing: %v, %v", missing, err)
	}
}

// The identity import is what keeps every client from hard-blocking after the
// move, so it has to actually change the destination's serverID.
func TestClientPutIdentityAndUsers(t *testing.T) {
	url, adminToken, schema := destination(t)
	c := migrate.NewClient(url, adminToken)
	ctx := context.Background()
	if err := c.OpenSession(ctx, "srcserverid01", testVersion, schema, 0, 0); err != nil {
		t.Fatal(err)
	}
	before := healthServerID(t, url)

	if err := c.PutIdentity(ctx, bytes.Repeat([]byte{0x5A}, 32)); err != nil {
		t.Fatalf("PutIdentity: %v", err)
	}
	if after := healthServerID(t, url); after == before {
		t.Fatal("serverID unchanged after the identity import")
	}

	list := []users.User{{Username: "admin", PasswordHash: "$2a$10$sourcehashsourcehashso",
		Role: users.RoleAdmin, CreatedAt: time.Now().UTC()}}
	if err := c.PutUsers(ctx, list); err != nil {
		t.Fatalf("PutUsers: %v", err)
	}
	// The session token must still work — that is the whole reason it is not a
	// device token, since the import just replaced users/.
	if _, err := c.State(ctx); err != nil {
		t.Fatalf("session token died with the users import: %v", err)
	}
}

func healthServerID(t *testing.T, baseURL string) string {
	t.Helper()
	resp, err := http.Get(baseURL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		ServerID string `json:"serverID"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out.ServerID
}
