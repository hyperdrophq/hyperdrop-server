package metadb

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb/prevrelease"
	"hyperdrop/server/internal/shareid"
)

// The tests here run the previous release's statements (prevrelease, the
// release a box on the newest one restarts when an update does not come
// healthy) against a volume this tree wrote. What this tree adds since that
// release owes a test here. rollback_older_test.go does the same with
// olderrelease, the release from before the volume record and the sharing
// tables.

func prevToken(t *testing.T, u prevrelease.User, id string) prevrelease.Token {
	t.Helper()
	for _, tok := range u.Tokens {
		if tok.ID == id {
			return tok
		}
	}
	t.Fatalf("%s holds no token %s in the previous release's reading", u.Username, id)
	return prevrelease.Token{}
}

// Every update path restarts the previous binary when the new one does not
// come healthy, so the previous server release (prevrelease, frozen from its
// commit by freeze.sh) must open, serve and edit a volume this tree wrote,
// and this tree must read the volume back whole afterwards: the additive
// columns and the sign_in_events rows kept, every row the previous release
// wrote read as it wrote it.
func TestThePreviousReleaseServesAVolumeThisTreeWrote(t *testing.T) {
	if prevrelease.Version == "" || prevrelease.Commit == "" {
		t.Fatal("prevrelease carries no frozen release")
	}
	dir := t.TempDir()
	now := time.Now()
	v := writeReleaseVolume(t, dir, now)

	// The provisioner's operator subcommands open the volume as it is.
	asIs, err := prevrelease.OpenAsIs(dir)
	if err != nil {
		t.Fatalf("server %s OpenAsIs: %v", prevrelease.Version, err)
	}
	if admins, err := asIs.AdminNames(); err != nil || !slices.Equal(admins, []string{"owner"}) {
		t.Fatalf("server %s admins: %v, %v", prevrelease.Version, admins, err)
	}
	if err := asIs.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", prevrelease.Version, err)
	}
	client := prevrelease.ClientInfo{Version: prevrelease.Version, Platform: "macos"}

	u, err := prev.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Tokens) != v.tokenCount {
		t.Fatalf("server %s reads %d tokens of alice, want %d", prevrelease.Version, len(u.Tokens), v.tokenCount)
	}
	if tok := prevToken(t, u, v.desktop); tok.Label != "MacBook" || tok.ViaToken != v.phone || tok.Kind != "" {
		t.Fatalf("server %s reads the computer the phone signed in as %+v", prevrelease.Version, tok)
	}
	if tok := prevToken(t, u, v.webID); tok.Kind != prevrelease.TokenKindWeb {
		t.Fatalf("server %s reads the web session as %+v", prevrelease.Version, tok)
	}
	if tok := prevToken(t, u, v.approvedWebID); tok.Kind != prevrelease.TokenKindWeb || tok.ViaToken != v.phone {
		t.Fatalf("server %s reads the approved web session as %+v", prevrelease.Version, tok)
	}

	// An AI app's connection is a row the previous release lists with the
	// devices and never accepts as a bearer.
	if tok := prevToken(t, u, v.agentID); tok.Kind != TokenKindAgent || tok.ViaToken != v.phone {
		t.Fatalf("server %s reads the AI app's connection as %+v", prevrelease.Version, tok)
	}
	if _, err := prev.UserByToken(v.rawAgent, client); !errors.Is(err, prevrelease.ErrBadCredentials) {
		t.Fatalf("server %s accepts an AI app's connection as a token: %v", prevrelease.Version, err)
	}
	for _, raw := range []string{v.rawDesktop, v.rawPhone} {
		if got, err := prev.UserByToken(raw, client); err != nil || got.Username != "alice" {
			t.Fatalf("server %s authenticates a token as %q: %v", prevrelease.Version, got.Username, err)
		}
	}
	if got, _, err := prev.UserByWebSession(v.rawWeb, client, time.Now(), true); err != nil || got.Username != "alice" {
		t.Fatalf("server %s authenticates the web session as %q: %v", prevrelease.Version, got.Username, err)
	}

	if err := prev.RevokeToken("alice", v.desktop2); err != nil {
		t.Fatalf("server %s signs out a computer the phone signed in: %v", prevrelease.Version, err)
	}
	if err := prev.RevokeToken("alice", v.tablet); err != nil {
		t.Fatalf("server %s signs out the device that allowed an AI app: %v", prevrelease.Version, err)
	}
	if _, err := prev.UserByToken(v.rawDesktop2, client); !errors.Is(err, prevrelease.ErrBadCredentials) {
		t.Fatalf("server %s still accepts the signed-out computer: %v", prevrelease.Version, err)
	}
	rawLaptop, err := prev.MintToken("alice", "Linux laptop")
	if err != nil {
		t.Fatalf("server %s mints a token: %v", prevrelease.Version, err)
	}
	if got, err := prev.UserByToken(rawLaptop, client); err != nil || got.Username != "alice" {
		t.Fatalf("server %s authenticates the token it minted as %q: %v", prevrelease.Version, got.Username, err)
	}

	claim, err := prev.ClaimDeviceLink(v.linkSecret, "Pixel 9", "android", "198.51.100.2", now.Add(time.Second))
	if err != nil {
		t.Fatalf("server %s claims the device link: %v", prevrelease.Version, err)
	}
	if err := prev.ApproveDeviceLink("alice", v.studio, v.linkID, claim.Number, now.Add(2*time.Second)); err != nil {
		t.Fatalf("server %s approves the device link: %v", prevrelease.Version, err)
	}
	_, rawPixel, pending, err := prev.SpendDeviceLink(claim.ClaimID, claim.PollSecret, now.Add(3*time.Second))
	if err != nil || pending || rawPixel == "" {
		t.Fatalf("server %s spends the device link: pending %v, %v", prevrelease.Version, pending, err)
	}

	page, err := prev.List(prevrelease.ListQuery{Owner: "alice"})
	if err != nil {
		t.Fatalf("server %s lists shares: %v", prevrelease.Version, err)
	}
	if len(page.Shares) != 1 || page.Shares[0].ID != v.shareID || len(page.Shares[0].Files) != 2 || page.TotalBytes != 8 {
		t.Fatalf("server %s lists %+v", prevrelease.Version, page)
	}
	if f, err := prev.ResolveSlug(v.shareID, v.slugC); err != nil || f.Path != "b/c.txt" {
		t.Fatalf("server %s resolves a slug to %+v: %v", prevrelease.Version, f, err)
	}
	sites, err := prev.List(prevrelease.ListQuery{Owner: "owner"})
	if err != nil {
		t.Fatalf("server %s lists the administrator's shares: %v", prevrelease.Version, err)
	}
	// The volume holds other shares of this owner; the published site is
	// found by its id.
	var published *prevrelease.Share
	for i := range sites.Shares {
		if sites.Shares[i].ID == v.siteID {
			published = &sites.Shares[i]
		}
	}
	if published == nil || len(published.Files) != 2 || published.Bytes != 14 {
		t.Fatalf("server %s lists the published site as %+v", prevrelease.Version, sites)
	}
	if f, err := prev.ResolveSlug(v.siteID, v.slugIndex); err != nil || f.Path != "index.html" || f.Size != 9 || f.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("server %s resolves the replaced page to %+v: %v", prevrelease.Version, f, err)
	}
	if f, err := prev.ResolveSlug(v.siteID, v.slugPicture); err != nil || f.Path != "img/new.png" || f.Pending {
		t.Fatalf("server %s resolves the published picture to %+v: %v", prevrelease.Version, f, err)
	}
	if _, err := prev.CommitFile(prevrelease.CommitInput{ShareID: v.siteID, Path: "img/more.png", Size: 3, Mime: "image/png"}); err != nil {
		t.Fatalf("server %s commits into the published site: %v", prevrelease.Version, err)
	}
	if _, err := prev.UpdateShare(v.shareID, prevrelease.UpdateOptions{SetName: true, Name: "Holiday 2026"}); err != nil {
		t.Fatalf("server %s renames the share: %v", prevrelease.Version, err)
	}
	if _, err := prev.CommitFile(prevrelease.CommitInput{ShareID: v.shareID, Path: "b/d.txt", Size: 4, Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits a file: %v", prevrelease.Version, err)
	}
	notes, err := prev.CreateShare(prevrelease.CreateOptions{Name: "Notes", Owner: "alice",
		Files: []prevrelease.PendingFile{{Path: "notes.txt", Size: 2}}})
	if err != nil {
		t.Fatalf("server %s creates a share: %v", prevrelease.Version, err)
	}
	// The owner's direct links: the previous release deletes a share (the
	// keys cascade), deletes a file (its key stays) and replaces one (its
	// key follows the donated slug).
	if err := prev.DeleteShare(v.doomedID); err != nil {
		t.Fatalf("server %s deletes a share holding file keys: %v", prevrelease.Version, err)
	}
	if _, _, err := prev.RemoveFiles(v.keysID, []string{"k1.txt"}); err != nil {
		t.Fatalf("server %s deletes a file holding a key: %v", prevrelease.Version, err)
	}
	if _, err := prev.CommitFile(prevrelease.CommitInput{ShareID: v.keysID, Path: "k3.txt", Size: 1, Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits the replacement: %v", prevrelease.Version, err)
	}
	if _, err := prev.ReplaceEntry(v.keysID, "k3.txt", "k2.txt"); err != nil {
		t.Fatalf("server %s replaces a file holding a key: %v", prevrelease.Version, err)
	}
	if err := prev.DeleteUser("bob"); err != nil {
		t.Fatalf("server %s deletes an account a phone signed a computer in for: %v", prevrelease.Version, err)
	}
	if _, err := prev.PruneWebSessions(time.Now()); err != nil {
		t.Fatalf("server %s prunes web sessions: %v", prevrelease.Version, err)
	}
	// The previous release checks a recovery code against the keyed hash and
	// spends it.
	if err := prev.VerifySecondFactor("owner", v.recovery[0], now.Add(time.Minute)); err != nil {
		t.Fatalf("server %s checks a keyed recovery code: %v", prevrelease.Version, err)
	}
	if owner, err := prev.User("owner"); err != nil || owner.RecoveryCodesLeft != len(v.recovery)-1 {
		t.Fatalf("server %s reads the owner's codes left as %d: %v", prevrelease.Version, owner.RecoveryCodesLeft, err)
	}
	// The previous release edits another setting of the account an
	// administrator named: the display name stays as this tree wrote it.
	aliceQuota := int64(4096)
	if _, err := prev.UpdateUser("alice", prevrelease.Settings{QuotaBytes: &aliceQuota}); err != nil {
		t.Fatalf("server %s edits alice: %v", prevrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", prevrelease.Version, err)
	}
	defer db.Close()
	if alice, err := db.User("alice"); err != nil || alice.DisplayName != "Alice Lane" || alice.QuotaBytes != aliceQuota {
		t.Fatalf("alice after server %s edited her: name %q, quota %d, %v; want Alice Lane and %d",
			prevrelease.Version, alice.DisplayName, alice.QuotaBytes, err, aliceQuota)
	}
	err = db.read(func(tx *sql.Tx) error {
		var integrity string
		if err := tx.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil {
			return err
		}
		if integrity != "ok" {
			t.Errorf("integrity_check: %s", integrity)
		}
		rows, err := tx.Query(`PRAGMA foreign_key_check`)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			t.Error("foreign_key_check reports a dangling reference")
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := db.ResolveFileKey(v.doomedKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the key of the share server %s deleted resolves: %v", prevrelease.Version, err)
	}
	if _, slug, err := db.ResolveFileKey(v.deletedKey); err != nil || slug != v.deletedSlug {
		t.Fatalf("the key of the file server %s deleted reads back as %s, %v", prevrelease.Version, slug, err)
	}
	if _, err := db.ResolveSlug(v.keysID, v.deletedSlug); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the deleted file's slug resolves: %v", err)
	}
	if n, err := db.PruneOrphanFileLinks(); err != nil || n != 1 {
		t.Fatalf("the sweep removed %d keys, %v, want the deleted file's", n, err)
	}
	if _, _, err := db.ResolveFileKey(v.deletedKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the swept key resolves: %v", err)
	}
	if shareID, slug, err := db.ResolveFileKey(v.replacedKey); err != nil || shareID != v.keysID || slug != v.replacedSlug {
		t.Fatalf("the replaced file's key reads back as %s, %s, %v", shareID, slug, err)
	}
	if f, err := db.ResolveSlug(v.keysID, v.replacedSlug); err != nil || f.Path != "k3.txt" {
		t.Fatalf("the replaced file's slug names %+v, %v", f, err)
	}

	desktop := tokenOf(t, db, "alice", TokenHash(v.rawDesktop))
	if desktop.SignInMethod != SignInMethodPhone || desktop.ApprovedByLabel != "iPhone" || desktop.ViaToken != v.phone ||
		desktop.ClientVersion != prevrelease.Version {
		t.Fatalf("the computer the phone signed in reads back as %+v", desktop)
	}
	laptop := tokenOf(t, db, "alice", TokenHash(rawLaptop))
	if laptop.SignInMethod != "" || laptop.ApprovedByLabel != "" || laptop.ViaToken != "" {
		t.Fatalf("the token server %s minted reads back as %+v", prevrelease.Version, laptop)
	}
	if pixel := tokenOf(t, db, "alice", TokenHash(rawPixel)); pixel.ViaToken != v.studio || pixel.SignInMethod != SignInMethodApproved {
		t.Fatalf("the phone the device link signed in reads back as %+v", pixel)
	}
	ids := tokenIDs(t, db, "alice")
	if slices.Contains(ids, v.desktop2) || slices.Contains(ids, v.tablet) || len(ids) != v.tokenCount {
		t.Fatalf("alice's tokens read back as %v (%d before, two revoked, two minted)", ids, v.tokenCount)
	}
	// The AI app the phone allowed still calls; the one the tablet allowed,
	// whose device the previous release signed out alone, is ended and
	// pruned.
	if u, _, err := db.UserByAgentToken(v.rawAgent, time.Now()); err != nil || u.Username != "alice" {
		t.Fatalf("this tree authenticates the AI app's connection as %q: %v", u.Username, err)
	}
	if _, _, err := db.UserByAgentToken(v.rawTabletAgent, time.Now()); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("this tree accepts the AI app the signed-out tablet allowed: %v", err)
	}
	if n, err := db.PruneAgentConnections(time.Now()); err != nil || n != 1 {
		t.Fatalf("prune after the rollback = %d %v, want the tablet's AI app", n, err)
	}
	if web := tokenOf(t, db, "alice", WebSessionHash(v.rawWeb)); web.Kind != TokenKindWeb || web.ID != v.webID {
		t.Fatalf("the web session reads back as %+v", web)
	}
	if got, _, err := db.UserByWebSession(v.rawWeb, ClientInfo{}, time.Now(), false); err != nil || got.Username != "alice" {
		t.Fatalf("this tree authenticates the web session as %q: %v", got.Username, err)
	}
	if got, err := db.UserByToken(v.rawDesktop, ClientInfo{}); err != nil || got.Username != "alice" {
		t.Fatalf("this tree authenticates the computer as %q: %v", got.Username, err)
	}

	events := signInEvents(t, db, "alice")
	if len(events) != 2 {
		t.Fatalf("alice's sign-in events read back as %+v", events)
	}
	for _, e := range events {
		if e.ApproverTokenID != v.phone || e.ApproverLabel != "iPhone" {
			t.Fatalf("a sign-in event reads back as %+v", e)
		}
	}
	if !slices.ContainsFunc(events, func(e signInEvent) bool { return e.TokenID == v.desktop2 && e.Label == "Windows PC" }) {
		t.Fatalf("the revoked computer's sign-in event is gone: %+v", events)
	}
	if n, err := db.SignInsApprovedSince(v.phone, now.Add(-DesktopSignInWindow)); err != nil || n != 2 {
		t.Fatalf("the phone's approvals read back as %d: %v", n, err)
	}
	if _, _, err := db.MintDesktopSignIn("alice", v.phone, "iMac", "macos", "mark-4", now); err != nil {
		t.Fatalf("the phone's third sign-in of the day: %v", err)
	}
	if _, _, err := db.MintDesktopSignIn("alice", v.phone, "Studio desk", "macos", "mark-5", now); !errors.Is(err, ErrSignInLimit) {
		t.Fatalf("the phone's fourth sign-in of the day: %v, want ErrSignInLimit", err)
	}
	if _, err := db.User("bob"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("bob after server %s deleted him: %v", prevrelease.Version, err)
	}
	if events := signInEvents(t, db, "bob"); len(events) != 0 {
		t.Fatalf("bob's sign-in events outlive his account: %+v", events)
	}

	page2, err := db.List(ListQuery{Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if page2.Total != 2 || page2.TotalBytes != 12 {
		t.Fatalf("alice's shares read back as %+v", page2)
	}
	d, err := db.Share(v.shareID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "Holiday 2026" || len(d.Files) != 3 || fileSlug(t, db, v.shareID, "a.txt") != v.slugA ||
		fileSlug(t, db, v.shareID, "b/c.txt") != v.slugC {
		t.Fatalf("the share reads back as %+v", d)
	}
	if !d.LinksOff() {
		t.Fatalf("the share whose links were off reads back with them on after server %s edited it", prevrelease.Version)
	}
	site, err := db.Share(v.siteID)
	if err != nil {
		t.Fatal(err)
	}
	if len(site.Files) != 3 || fileSlug(t, db, v.siteID, "index.html") != v.slugIndex || fileSlug(t, db, v.siteID, "img/new.png") != v.slugPicture {
		t.Fatalf("the published site reads back as %+v", site)
	}
	if f, err := db.File(notes.ID, "notes.txt"); err != nil || !f.Pending {
		t.Fatalf("the pending file server %s declared reads back as %+v: %v", prevrelease.Version, f, err)
	}
	if err := db.VerifySecondFactor("owner", v.recovery[0], now.Add(time.Minute)); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("the recovery code server %s spent is accepted again on this tree: %v", prevrelease.Version, err)
	}
	if err := db.VerifySecondFactor("owner", v.recovery[1], now.Add(time.Minute)); err != nil {
		t.Fatalf("the recovery code server %s left unspent is refused, back on this tree: %v", prevrelease.Version, err)
	}
}

// A copy this tree's backup wrote is one the previous release restores: its
// boot check fails on the damaged live file, it picks the copy, and the
// share the copy holds serves.
func TestThePreviousReleaseRestoresACopyThisTreeWrote(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("owner", "pw-owner", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	share, err := db.CreateShare(CreateOptions{Name: "kept", Owner: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	copyPath, err := Backup(context.Background(), db, filepath.Join(dir, "backups"), at)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	corrupt(t, filepath.Join(dir, FileName))

	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open over a damaged file: %v", prevrelease.Version, err)
	}
	defer prev.Close()
	if rec, ok := prevrelease.ReadRecovered(dir); !ok || rec.Backup != copyPath {
		t.Fatalf("server %s restored %+v (%v), want %s", prevrelease.Version, rec, ok, copyPath)
	}
	got, err := prev.Share(share.ID)
	if err != nil || got.Name != "kept" {
		t.Fatalf("server %s reads the restored share as %q: %v", prevrelease.Version, got.Name, err)
	}
}

// shares_copying holds the duplicates still copying, and CopyingShares reads
// that index alone. The previous release names the index in no statement, so
// SQLite keeps it for that release's writes as for this tree's: a duplicate
// the previous release starts or finishes on a volume this tree wrote is what
// this tree's boot reads afterwards. A volume the previous release served
// without the index (one this tree's background build had not reached) gets
// it built whole from the rows by BuildDeferred.
func TestThePreviousReleaseKeepsTheCopyingIndexRight(t *testing.T) {
	for _, built := range []bool{true, false} {
		name := "the index built before the rollback"
		if !built {
			name = "the index not built before the rollback"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			mustUser(t, db, "alice")
			src := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice", Files: []PendingFile{{Path: "a.txt", Size: 1}}})
			commit(t, db, src.ID, "a.txt", 1)
			kept, _ := duplicate(t, db, src.ID, DuplicateOptions{})
			finished, _ := duplicate(t, db, src.ID, DuplicateOptions{})
			if !built {
				if _, err := db.w.Exec(`DROP INDEX shares_copying`); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			prev, err := prevrelease.Open(dir)
			if err != nil {
				t.Fatalf("server %s serving open: %v", prevrelease.Version, err)
			}
			want := []string{kept.ID, finished.ID}
			slices.Sort(want)
			if ids, err := prev.CopyingShares(); err != nil || !slices.Equal(ids, want) {
				t.Fatalf("server %s reads the copies in progress as %v, %v, want %v", prevrelease.Version, ids, err, want)
			}
			if err := prev.FinishCopy(finished.ID); err != nil {
				t.Fatalf("server %s finishes a copy: %v", prevrelease.Version, err)
			}
			started, err := prev.DuplicateShare(src.ID, prevrelease.DuplicateOptions{NewID: shareid.NewID()})
			if err != nil {
				t.Fatalf("server %s starts a copy: %v", prevrelease.Version, err)
			}
			if err := prev.Close(); err != nil {
				t.Fatal(err)
			}

			db, err = Open(dir)
			if err != nil {
				t.Fatalf("Open after the previous release: %v", err)
			}
			defer db.Close()
			wantBuilt := 1
			if built {
				wantBuilt = 0
			}
			if n, _, err := db.BuildDeferred(); err != nil || n != wantBuilt {
				t.Fatalf("BuildDeferred = %d, %v, want %d", n, err, wantBuilt)
			}
			// The plan is read on the write connection, which built the index:
			// an EXPLAIN runs no statement, so a read connection that loaded
			// the schema before the build would answer from that schema.
			var plan []string
			rows, err := db.w.Query("EXPLAIN QUERY PLAN " + copyingSharesSQL)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var id, parent, unused int
				var detail string
				if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
					t.Fatal(err)
				}
				plan = append(plan, detail)
			}
			if err := rows.Close(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(plan, "\n"), "shares_copying") {
				t.Fatalf("the plan does not use shares_copying:\n%s", strings.Join(plan, "\n"))
			}
			want = []string{kept.ID, started.ID}
			slices.Sort(want)
			if ids, err := db.CopyingShares(); err != nil || !slices.Equal(ids, want) {
				t.Fatalf("CopyingShares after the previous release = %v, %v, want %v", ids, err, want)
			}
			var verdict string
			if err := db.r.QueryRow(`PRAGMA integrity_check`).Scan(&verdict); err != nil || verdict != "ok" {
				t.Fatalf("integrity_check after the previous release = %q, %v", verdict, err)
			}
		})
	}
}

// An earlier server can replace the bot token, but cannot update the new
// signing secret. Its credential generation must invalidate the old key.
func TestSlackEventKeyAfterRollback(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := newProvider(t, db)
	s := ProviderSecrets{ClientSecret: "client", RosterToken: "bot", SlackSigningSecret: "signing-secret"}
	if err = db.SetProviderCredentials(p.ID, "app", "Example", "", []LoginTenant{{ID: "T1"}}, s, "", loginNow); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = prev.SetProviderCredentials(p.ID, "app", "Example", "", []prevrelease.LoginTenant{{ID: "T1"}},
		prevrelease.ProviderSecrets{ClientSecret: "client", RosterToken: "replacement"}, "", loginNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = prev.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, err := db.ProviderSecrets(p.ID); err != nil || got.SlackSigningSecret != "" || got.RosterToken != "replacement" {
		t.Fatalf("stale signing key after rollback or read failed: %v", err)
	}
	if p, err := db.LoginProvider(p.ID); err != nil || p.HasSlackSigningSecret {
		t.Fatal("stale event configuration")
	}
}
