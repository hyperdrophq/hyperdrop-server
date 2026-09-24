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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/sharefs"
)

const testVersion = "1.1.0"

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// aSlug is a fixed UUIDv4-shaped slug: a record's slugs are validated on the
// way in, so a test record cannot make one up.
func aSlug(n int) string { return fmt.Sprintf("0192b3c4-5678-4abc-8def-%012d", n) }

// destination starts a real HyperDrop API on a temp volume and returns its base
// URL, an admin bearer token and its data schema.
func destination(t *testing.T) (string, string, int) {
	t.Helper()
	dir := t.TempDir()
	db, fs := backend(t, dir)
	if err := db.EnsureAdmin("", "test-admin-password"); err != nil {
		t.Fatal(err)
	}
	token, err := db.MintToken(metadb.DefaultAdminName, "test")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewWithMigration(api.Backend{DB: db, FS: fs},
		testVersion, nil, nil, api.Deployment{DataDir: dir}))
	t.Cleanup(srv.Close)
	return srv.URL, token, metadb.SchemaVersion
}

// backend opens the rows and the bytes of one server on a temp volume.
func backend(t *testing.T, dir string) (*metadb.DB, *sharefs.FS) {
	t.Helper()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	fs, err := sharefs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return db, fs
}

func TestClientRoundTripsBlobsAndShares(t *testing.T) {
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

	rec := metadb.ShareRecord{ID: "aB3kD9xQm2", Name: "n", Owner: "admin", CreatedAt: time.Now(),
		Files: []metadb.FileRecord{{Path: "a.bin", Size: int64(len(payload)), Slug: aSlug(1), SHA256: h}}}
	stillMissing, err := c.PutShare(ctx, rec)
	if err != nil || len(stillMissing) != 0 {
		t.Fatalf("PutShare = %v, %v", stillMissing, err)
	}

	fps, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fps["aB3kD9xQm2"]; !ok {
		t.Fatalf("destination state missing the share: %v", fps)
	}
}

func TestClientSurfacesMissingHashesFromPutShare(t *testing.T) {
	url, adminToken, schema := destination(t)
	c := migrate.NewClient(url, adminToken)
	ctx := context.Background()
	if err := c.OpenSession(ctx, "srcserverid01", testVersion, schema, 0, 0); err != nil {
		t.Fatal(err)
	}
	h := hashOf([]byte("never uploaded"))
	rec := metadb.ShareRecord{ID: "aB3kD9xQm2", Name: "n", Owner: "admin", CreatedAt: time.Now(),
		Files: []metadb.FileRecord{{Path: "a.bin", Size: 4, Slug: aSlug(1), SHA256: h}}}

	missing, err := c.PutShare(ctx, rec)
	if err != nil {
		t.Fatalf("PutShare returned an error instead of the missing list: %v", err)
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

	list := []metadb.UserRecord{{User: metadb.User{Username: "admin",
		PasswordHash: "$2a$10$sourcehashsourcehashso",
		Role:         metadb.RoleAdmin, CreatedAt: time.Now().UTC()}}}
	if err := c.PutUsers(ctx, list); err != nil {
		t.Fatalf("PutUsers: %v", err)
	}
	// The session token must still work, which is the whole reason it is not a
	// device token: the import just replaced every account.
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
