package metadb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/domainconn"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb/olderrelease"
	"hyperdrop/server/internal/shareid"
)

// The tests here run the older release's statements (olderrelease, server
// 1.8.7: the newest release that knows neither the volume record nor the
// sharing tables, which a box updating from before contract 1.10 restarts
// when the update does not come healthy) against a volume this tree wrote.
// rollback_test.go does the same with prevrelease, the release before this
// tree's.

// rollbackVolume is what this tree wrote before the older release opens
// the volume: the raw credentials and ids the later steps check against.
type rollbackVolume struct {
	phone, studio, desktop, desktop2  string // alice's device token ids
	rawPhone, rawDesktop, rawDesktop2 string
	webID, approvedWebID              string // alice's web session ids
	rawWeb                            string
	rawAgent, agentID                 string // an AI app's connection the phone allowed
	tablet, rawTabletAgent            string // a device and the AI app's connection it allowed, which the older release signs out
	bobPhone                          string
	linkID, linkSecret                string // a device link the studio minted
	shareID, slugA, slugC             string
	siteID, slugIndex, slugPicture    string // the administrator's site, which a publish committed
	tokenCount                        int
	recovery                          []string // the owner's recovery codes

	// The owner's direct links: a share the older release deletes, and a
	// share whose first file it deletes and whose second it replaces.
	doomedID, keysID                   string
	doomedKey, deletedKey, replacedKey string
	deletedSlug, replacedSlug          string
}

// writeReleaseVolume fills dataDir with this tree's metadb: an administrator;
// alice, whom an administrator named "Alice Lane", with a phone, a computer
// signed in by password, two computers the phone signed in (their
// sign_in_events rows beside them), a web session and one the phone approved,
// and a device link; bob with a computer his phone signed in; a share of
// alice's with two committed files and its links off; the administrator's
// site, which a publish committed (a page replaced, a picture added and a
// stylesheet deleted in one transaction); and the administrator's second
// factor with its recovery codes. A publish still open writes no row: it
// lives in the share's stage/ directory alone (sharefs
// TestAPublishLeavesOnlyWhatThePreviousReleaseReads).
func writeReleaseVolume(t *testing.T, dataDir string, now time.Time) rollbackVolume {
	t.Helper()
	db, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()
	for _, u := range []struct{ name, role, display string }{{"owner", RoleAdmin, ""}, {"alice", RoleUser, "Alice Lane"}, {"bob", RoleUser, ""}} {
		s := Settings{}
		if u.display != "" {
			s.DisplayName = &u.display
		}
		if _, _, err := db.CreateUser(u.name, "pw-"+u.name, u.role, s); err != nil {
			t.Fatal(err)
		}
	}
	// The web fetch's record of the server version it last fetched for is
	// a settings row the older release never names.
	if err := db.SetSetting("webapp.fetchedFor", "1.4.0"); err != nil {
		t.Fatal(err)
	}
	var v rollbackVolume
	if v.rawPhone, err = db.MintToken("alice", "iPhone"); err != nil {
		t.Fatal(err)
	}
	v.phone = tokenOf(t, db, "alice", TokenHash(v.rawPhone)).ID
	v.studio = mintedID(t, db, "alice", "Mac Studio")
	if _, v.rawDesktop, err = db.MintDesktopSignIn("alice", v.phone, "MacBook", "macos", "mark-1", now); err != nil {
		t.Fatal(err)
	}
	v.desktop = tokenOf(t, db, "alice", TokenHash(v.rawDesktop)).ID
	if _, v.rawDesktop2, err = db.MintDesktopSignIn("alice", v.phone, "Windows PC", "windows", "mark-2", now); err != nil {
		t.Fatal(err)
	}
	v.desktop2 = tokenOf(t, db, "alice", TokenHash(v.rawDesktop2)).ID
	if v.rawWeb, err = db.MintWebSession("alice", "Firefox", false, now); err != nil {
		t.Fatal(err)
	}
	v.webID = tokenOf(t, db, "alice", WebSessionHash(v.rawWeb)).ID
	_, rawApproved, err := db.MintWebSessionApprovedBy("alice", v.phone, "Chrome", now)
	if err != nil {
		t.Fatal(err)
	}
	v.approvedWebID = tokenOf(t, db, "alice", WebSessionHash(rawApproved)).ID
	_, v.rawAgent, v.agentID, _, err = db.MintAgentConnectionApprovedBy("alice", v.phone, "AI app · Claude (claude.ai)", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ConfirmAgentConnection(v.rawAgent, now); err != nil {
		t.Fatal(err)
	}
	v.tablet = mintedID(t, db, "alice", "iPad")
	if _, v.rawTabletAgent, _, _, err = db.MintAgentConnectionApprovedBy("alice", v.tablet, "AI app · ChatGPT (chatgpt.com)", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.ConfirmAgentConnection(v.rawTabletAgent, now); err != nil {
		t.Fatal(err)
	}
	link, secret, err := db.MintDeviceLink("alice", v.studio, "203.0.113.7", false, now)
	if err != nil {
		t.Fatal(err)
	}
	v.linkID, v.linkSecret = link.ID, secret

	v.bobPhone = mintedID(t, db, "bob", "Pixel")
	if _, _, err := db.MintDesktopSignIn("bob", v.bobPhone, "ThinkPad", "linux", "mark-3", now); err != nil {
		t.Fatal(err)
	}

	d, err := db.CreateShare(CreateOptions{Name: "Holiday", Owner: "alice", Folder: true,
		Files: []PendingFile{{Path: "a.txt", Size: 3}, {Path: "b/c.txt", Size: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []PendingFile{{Path: "a.txt", Size: 3}, {Path: "b/c.txt", Size: 5}} {
		if _, err := db.CommitFile(CommitInput{ShareID: d.ID, Path: f.Path, Size: f.Size, Mime: "text/plain"}); err != nil {
			t.Fatal(err)
		}
	}
	v.shareID = d.ID
	v.slugA, v.slugC = fileSlug(t, db, d.ID, "a.txt"), fileSlug(t, db, d.ID, "b/c.txt")
	// The share's links are off: links_off_at is a column the previous
	// release never names.
	if _, err := db.UpdateShare(d.ID, UpdateOptions{SetLinksOff: true, LinksOff: true}); err != nil {
		t.Fatal(err)
	}

	site, err := db.CreateShare(CreateOptions{Name: "Site", Owner: "owner", Folder: true,
		Files: []PendingFile{{Path: "index.html", Size: 4}, {Path: "old.css", Size: 6}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []PendingFile{{Path: "index.html", Size: 4}, {Path: "old.css", Size: 6}} {
		if _, err := db.CommitFile(CommitInput{ShareID: site.ID, Path: f.Path, Size: f.Size, Mime: "text/plain"}); err != nil {
			t.Fatal(err)
		}
	}
	v.siteID, v.slugIndex = site.ID, fileSlug(t, db, site.ID, "index.html")
	if _, err := db.PublishFiles(site.ID, []PublishCommit{
		{Path: "index.html", Size: 9, SHA256: strings.Repeat("a", 64), Mime: "text/html"},
		{Path: "img/new.png", Size: 5, SHA256: strings.Repeat("b", 64), Mime: "image/png"},
	}, []string{"old.css"}, nil); err != nil {
		t.Fatal(err)
	}
	if fileSlug(t, db, site.ID, "index.html") != v.slugIndex {
		t.Fatal("the publish moved the replaced page's slug")
	}
	v.slugPicture = fileSlug(t, db, site.ID, "img/new.png")

	desktop := tokenOf(t, db, "alice", TokenHash(v.rawDesktop))
	if desktop.SignInMethod != SignInMethodPhone || desktop.ApprovedByLabel != "iPhone" || desktop.ViaToken != v.phone {
		t.Fatalf("the computer the phone signed in: %+v", desktop)
	}
	if n := len(signInEvents(t, db, "alice")); n != 2 {
		t.Fatalf("alice's sign-in events before the rollback = %d, want 2", n)
	}
	v.tokenCount = len(tokenIDs(t, db, "alice"))

	commit := func(shareID string, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if _, err := db.CommitFile(CommitInput{ShareID: shareID, Path: p, Size: 1, Mime: "text/plain"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	mintKey := func(shareID, path string) (slug, key string) {
		t.Helper()
		slug = fileSlug(t, db, shareID, path)
		keys, err := db.MintFileKeys(shareID, []string{slug}, now)
		if err != nil || keys[slug] == "" {
			t.Fatalf("mint a key for %s: %v, %v", path, keys, err)
		}
		return slug, keys[slug]
	}
	doomed, err := db.CreateShare(CreateOptions{Name: "Doomed", Owner: "owner", Files: []PendingFile{{Path: "d.txt", Size: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	commit(doomed.ID, "d.txt")
	v.doomedID = doomed.ID
	_, v.doomedKey = mintKey(doomed.ID, "d.txt")
	keyed, err := db.CreateShare(CreateOptions{Name: "Keyed", Owner: "owner", Folder: true,
		Files: []PendingFile{{Path: "k1.txt", Size: 1}, {Path: "k2.txt", Size: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	commit(keyed.ID, "k1.txt", "k2.txt")
	v.keysID = keyed.ID
	v.deletedSlug, v.deletedKey = mintKey(keyed.ID, "k1.txt")
	v.replacedSlug, v.replacedKey = mintKey(keyed.ID, "k2.txt")

	totpSecret, err := db.StartTOTP("owner")
	if err != nil {
		t.Fatal(err)
	}
	if v.recovery, err = db.ConfirmTOTP("owner", codeAt(t, totpSecret, now), now); err != nil {
		t.Fatal(err)
	}
	return v
}

// olderToken is alice's token with id in the older release's reading.
func olderToken(t *testing.T, u olderrelease.User, id string) olderrelease.Token {
	t.Helper()
	for _, tok := range u.Tokens {
		if tok.ID == id {
			return tok
		}
	}
	t.Fatalf("%s holds no token %s in the older release's reading", u.Username, id)
	return olderrelease.Token{}
}

// Every update path restarts the previous binary when the new one does not
// come healthy, so the previous server release (olderrelease, frozen from its
// commit by freeze.sh) must open, serve and edit a volume this tree wrote,
// and this tree must read the volume back whole afterwards: the additive
// columns and the sign_in_events rows kept, every row the older release
// wrote read as it wrote it.
func TestTheOlderReleaseServesAVolumeThisTreeWrote(t *testing.T) {
	if olderrelease.Version == "" || olderrelease.Commit == "" {
		t.Fatal("olderrelease carries no frozen release")
	}
	dir := t.TempDir()
	now := time.Now()
	v := writeReleaseVolume(t, dir, now)

	// The provisioner's operator subcommands open the volume as it is.
	asIs, err := olderrelease.OpenAsIs(dir)
	if err != nil {
		t.Fatalf("server %s OpenAsIs: %v", olderrelease.Version, err)
	}
	if admins, err := asIs.AdminNames(); err != nil || !slices.Equal(admins, []string{"owner"}) {
		t.Fatalf("server %s admins: %v, %v", olderrelease.Version, admins, err)
	}
	if err := asIs.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	client := olderrelease.ClientInfo{Version: olderrelease.Version, Platform: "macos"}

	u, err := prev.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Tokens) != v.tokenCount {
		t.Fatalf("server %s reads %d tokens of alice, want %d", olderrelease.Version, len(u.Tokens), v.tokenCount)
	}
	if tok := olderToken(t, u, v.desktop); tok.Label != "MacBook" || tok.ViaToken != v.phone || tok.Kind != "" {
		t.Fatalf("server %s reads the computer the phone signed in as %+v", olderrelease.Version, tok)
	}
	if tok := olderToken(t, u, v.webID); tok.Kind != olderrelease.TokenKindWeb {
		t.Fatalf("server %s reads the web session as %+v", olderrelease.Version, tok)
	}
	if tok := olderToken(t, u, v.approvedWebID); tok.Kind != olderrelease.TokenKindWeb || tok.ViaToken != v.phone {
		t.Fatalf("server %s reads the approved web session as %+v", olderrelease.Version, tok)
	}

	// An AI app's connection is a row the older release lists with the
	// devices and never accepts as a bearer.
	if tok := olderToken(t, u, v.agentID); tok.Kind != TokenKindAgent || tok.ViaToken != v.phone {
		t.Fatalf("server %s reads the AI app's connection as %+v", olderrelease.Version, tok)
	}
	if _, err := prev.UserByToken(v.rawAgent, client); !errors.Is(err, olderrelease.ErrBadCredentials) {
		t.Fatalf("server %s accepts an AI app's connection as a token: %v", olderrelease.Version, err)
	}
	for _, raw := range []string{v.rawDesktop, v.rawPhone} {
		if got, err := prev.UserByToken(raw, client); err != nil || got.Username != "alice" {
			t.Fatalf("server %s authenticates a token as %q: %v", olderrelease.Version, got.Username, err)
		}
	}
	if got, _, err := prev.UserByWebSession(v.rawWeb, client, time.Now(), true); err != nil || got.Username != "alice" {
		t.Fatalf("server %s authenticates the web session as %q: %v", olderrelease.Version, got.Username, err)
	}

	if err := prev.RevokeToken("alice", v.desktop2); err != nil {
		t.Fatalf("server %s signs out a computer the phone signed in: %v", olderrelease.Version, err)
	}
	if err := prev.RevokeToken("alice", v.tablet); err != nil {
		t.Fatalf("server %s signs out the device that allowed an AI app: %v", olderrelease.Version, err)
	}
	if _, err := prev.UserByToken(v.rawDesktop2, client); !errors.Is(err, olderrelease.ErrBadCredentials) {
		t.Fatalf("server %s still accepts the signed-out computer: %v", olderrelease.Version, err)
	}
	rawLaptop, err := prev.MintToken("alice", "Linux laptop")
	if err != nil {
		t.Fatalf("server %s mints a token: %v", olderrelease.Version, err)
	}
	if got, err := prev.UserByToken(rawLaptop, client); err != nil || got.Username != "alice" {
		t.Fatalf("server %s authenticates the token it minted as %q: %v", olderrelease.Version, got.Username, err)
	}

	claim, err := prev.ClaimDeviceLink(v.linkSecret, "Pixel 9", "android", "198.51.100.2", now.Add(time.Second))
	if err != nil {
		t.Fatalf("server %s claims the device link: %v", olderrelease.Version, err)
	}
	if err := prev.ApproveDeviceLink("alice", v.studio, v.linkID, claim.Number, now.Add(2*time.Second)); err != nil {
		t.Fatalf("server %s approves the device link: %v", olderrelease.Version, err)
	}
	_, rawPixel, pending, err := prev.SpendDeviceLink(claim.ClaimID, claim.PollSecret, now.Add(3*time.Second))
	if err != nil || pending || rawPixel == "" {
		t.Fatalf("server %s spends the device link: pending %v, %v", olderrelease.Version, pending, err)
	}

	page, err := prev.List(olderrelease.ListQuery{Owner: "alice"})
	if err != nil {
		t.Fatalf("server %s lists shares: %v", olderrelease.Version, err)
	}
	if len(page.Shares) != 1 || page.Shares[0].ID != v.shareID || len(page.Shares[0].Files) != 2 || page.TotalBytes != 8 {
		t.Fatalf("server %s lists %+v", olderrelease.Version, page)
	}
	if f, err := prev.ResolveSlug(v.shareID, v.slugC); err != nil || f.Path != "b/c.txt" {
		t.Fatalf("server %s resolves a slug to %+v: %v", olderrelease.Version, f, err)
	}
	sites, err := prev.List(olderrelease.ListQuery{Owner: "owner"})
	if err != nil {
		t.Fatalf("server %s lists the administrator's shares: %v", olderrelease.Version, err)
	}
	// The volume holds other shares of this owner; the published site is
	// found by its id.
	var published *olderrelease.Share
	for i := range sites.Shares {
		if sites.Shares[i].ID == v.siteID {
			published = &sites.Shares[i]
		}
	}
	if published == nil || len(published.Files) != 2 || published.Bytes != 14 {
		t.Fatalf("server %s lists the published site as %+v", olderrelease.Version, sites)
	}
	if f, err := prev.ResolveSlug(v.siteID, v.slugIndex); err != nil || f.Path != "index.html" || f.Size != 9 || f.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("server %s resolves the replaced page to %+v: %v", olderrelease.Version, f, err)
	}
	if f, err := prev.ResolveSlug(v.siteID, v.slugPicture); err != nil || f.Path != "img/new.png" || f.Pending {
		t.Fatalf("server %s resolves the published picture to %+v: %v", olderrelease.Version, f, err)
	}
	if _, err := prev.CommitFile(olderrelease.CommitInput{ShareID: v.siteID, Path: "img/more.png", Size: 3, Mime: "image/png"}); err != nil {
		t.Fatalf("server %s commits into the published site: %v", olderrelease.Version, err)
	}
	if _, err := prev.UpdateShare(v.shareID, olderrelease.UpdateOptions{SetName: true, Name: "Holiday 2026"}); err != nil {
		t.Fatalf("server %s renames the share: %v", olderrelease.Version, err)
	}
	if _, err := prev.CommitFile(olderrelease.CommitInput{ShareID: v.shareID, Path: "b/d.txt", Size: 4, Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits a file: %v", olderrelease.Version, err)
	}
	notes, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Notes", Owner: "alice",
		Files: []olderrelease.PendingFile{{Path: "notes.txt", Size: 2}}})
	if err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	// The file keys the older release never reads: it deletes a share
	// (the keys cascade), deletes a file (its key stays) and replaces one
	// (its key follows the donated slug).
	if err := prev.DeleteShare(v.doomedID); err != nil {
		t.Fatalf("server %s deletes a share holding file keys: %v", olderrelease.Version, err)
	}
	if _, _, err := prev.RemoveFiles(v.keysID, []string{"k1.txt"}); err != nil {
		t.Fatalf("server %s deletes a file holding a key: %v", olderrelease.Version, err)
	}
	if _, err := prev.CommitFile(olderrelease.CommitInput{ShareID: v.keysID, Path: "k3.txt", Size: 1, Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits the replacement: %v", olderrelease.Version, err)
	}
	if _, err := prev.ReplaceEntry(v.keysID, "k3.txt", "k2.txt"); err != nil {
		t.Fatalf("server %s replaces a file holding a key: %v", olderrelease.Version, err)
	}
	if err := prev.DeleteUser("bob"); err != nil {
		t.Fatalf("server %s deletes an account a phone signed a computer in for: %v", olderrelease.Version, err)
	}
	if _, err := prev.PruneWebSessions(time.Now()); err != nil {
		t.Fatalf("server %s prunes web sessions: %v", olderrelease.Version, err)
	}
	// The older release checks a recovery code against the keyed hash and
	// spends it.
	if err := prev.VerifySecondFactor("owner", v.recovery[0], now.Add(time.Minute)); err != nil {
		t.Fatalf("server %s checks a keyed recovery code: %v", olderrelease.Version, err)
	}
	if owner, err := prev.User("owner"); err != nil || owner.RecoveryCodesLeft != len(v.recovery)-1 {
		t.Fatalf("server %s reads the owner's codes left as %d: %v", olderrelease.Version, owner.RecoveryCodesLeft, err)
	}
	// The older release edits the account an administrator named, a column
	// it never names.
	aliceQuota := int64(4096)
	if _, err := prev.UpdateUser("alice", olderrelease.Settings{QuotaBytes: &aliceQuota}); err != nil {
		t.Fatalf("server %s edits alice: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	if alice, err := db.User("alice"); err != nil || alice.DisplayName != "Alice Lane" || alice.QuotaBytes != aliceQuota {
		t.Fatalf("alice after server %s edited her: name %q, quota %d, %v; want Alice Lane and %d",
			olderrelease.Version, alice.DisplayName, alice.QuotaBytes, err, aliceQuota)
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
		t.Fatalf("the key of the share server %s deleted resolves: %v", olderrelease.Version, err)
	}
	if _, slug, err := db.ResolveFileKey(v.deletedKey); err != nil || slug != v.deletedSlug {
		t.Fatalf("the key of the file server %s deleted reads back as %s, %v", olderrelease.Version, slug, err)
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
		desktop.ClientVersion != olderrelease.Version {
		t.Fatalf("the computer the phone signed in reads back as %+v", desktop)
	}
	laptop := tokenOf(t, db, "alice", TokenHash(rawLaptop))
	if laptop.SignInMethod != "" || laptop.ApprovedByLabel != "" || laptop.ViaToken != "" {
		t.Fatalf("the token server %s minted reads back as %+v", olderrelease.Version, laptop)
	}
	if pixel := tokenOf(t, db, "alice", TokenHash(rawPixel)); pixel.ViaToken != v.studio || pixel.SignInMethod != SignInMethodApproved {
		t.Fatalf("the phone the device link signed in reads back as %+v", pixel)
	}
	ids := tokenIDs(t, db, "alice")
	if slices.Contains(ids, v.desktop2) || slices.Contains(ids, v.tablet) || len(ids) != v.tokenCount {
		t.Fatalf("alice's tokens read back as %v (%d before, two revoked, two minted)", ids, v.tokenCount)
	}
	// The AI app the phone allowed still calls; the one the tablet allowed,
	// whose device the older release signed out alone, is ended and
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
		t.Fatalf("bob after server %s deleted him: %v", olderrelease.Version, err)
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
		t.Fatalf("the share whose links were off reads back with them on after server %s edited it", olderrelease.Version)
	}
	site, err := db.Share(v.siteID)
	if err != nil {
		t.Fatal(err)
	}
	if len(site.Files) != 3 || fileSlug(t, db, v.siteID, "index.html") != v.slugIndex || fileSlug(t, db, v.siteID, "img/new.png") != v.slugPicture {
		t.Fatalf("the published site reads back as %+v", site)
	}
	if f, err := db.File(notes.ID, "notes.txt"); err != nil || !f.Pending {
		t.Fatalf("the pending file server %s declared reads back as %+v: %v", olderrelease.Version, f, err)
	}
	if err := db.VerifySecondFactor("owner", v.recovery[0], now.Add(time.Minute)); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("the recovery code server %s spent is accepted again on this tree: %v", olderrelease.Version, err)
	}
	if err := db.VerifySecondFactor("owner", v.recovery[1], now.Add(time.Minute)); err != nil {
		t.Fatalf("the recovery code server %s left unspent is refused, back on this tree: %v", olderrelease.Version, err)
	}
}

// A copy this tree's backup wrote is one the older release restores: its
// boot check fails on the damaged live file, it picks the copy, and the
// share the copy holds serves.
func TestTheOlderReleaseRestoresACopyThisTreeWrote(t *testing.T) {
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

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open over a damaged file: %v", olderrelease.Version, err)
	}
	defer prev.Close()
	if rec, ok := olderrelease.ReadRecovered(dir); !ok || rec.Backup != copyPath {
		t.Fatalf("server %s restored %+v (%v), want %s", olderrelease.Version, rec, ok, copyPath)
	}
	got, err := prev.Share(share.ID)
	if err != nil || got.Name != "kept" {
		t.Fatalf("server %s reads the restored share as %q: %v", olderrelease.Version, got.Name, err)
	}
}

// The domain changes a server remembers are one settings row. The previous
// release opens, serves and edits other settings of a volume holding it, and
// this tree reads the row back untouched.
func TestTheSettingRollsBackUnread(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("owner", "pw-owner", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	c := domainconn.Change{From: "old.example.com", To: "new.example.com", At: now}
	if err := db.RecordDomainChange(c, now); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if err := prev.SetSetting("webapp.fetchedFor", "1.4.0"); err != nil {
		t.Fatalf("server %s edits a setting: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	got, err := db.DomainChanges(now)
	if err != nil || len(got) != 1 || got[0].To != c.To || got[0].From != c.From {
		t.Fatalf("the change reads back as %+v, %v", got, err)
	}
}

// The last integrity scan is one meta row the older release never
// names. It opens, serves and edits a setting of a volume holding it, and
// this tree reads the record back unchanged.
func TestTheRollbackReleaseIgnoresTheIntegrityRecord(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("owner", "pw-owner", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	scan := IntegrityScan{At: time.Unix(0, time.Now().UnixNano()), Files: 58, Missing: 3}
	if err := db.RecordIntegrityScan(scan); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if _, err := prev.User("owner"); err != nil {
		t.Fatalf("server %s reads the account: %v", olderrelease.Version, err)
	}
	if err := prev.SetSetting("webapp.fetchedFor", "1.4.0"); err != nil {
		t.Fatalf("server %s edits a setting: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	got, ok, err := db.LastIntegrityScan()
	if err != nil || !ok || !got.At.Equal(scan.At) || got.Files != scan.Files || got.Missing != scan.Missing {
		t.Fatalf("the record reads back as %+v, %v, %v; want %+v", got, ok, err, scan)
	}
	if v, ok, err := db.Setting("webapp.fetchedFor"); err != nil || !ok || v != "1.4.0" {
		t.Fatalf("the older release's setting reads back as %q, %v, %v", v, ok, err)
	}
}

// A clean close's record never outlives a write by the older release: a
// rollback to it serves the volume, and either its open takes the record
// away or the rename it makes moves the file's size or modification time
// under a record it ignores. The next open of this tree then checks the file
// and runs every boot repair again (rekeyFolds among them), and a folded
// lookup finds the renamed folder.
func TestARollbackWriteDefeatsTheRecord(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "s", Owner: "alice"})
	if _, err := db.AddFolder(sh.ID, "Plans"); err != nil {
		t.Fatal(err)
	}
	if recorded, err := db.CloseClean(nil); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if _, err := prev.MoveEntries(sh.ID, "Plans", "Pläne"); err != nil {
		t.Fatalf("server %s renames a folder: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	st := db.OpenStats()
	distrusts := []string{"no record", "modification time differs", "size differs"}
	if st.Trusted || !st.Checked || !slices.Contains(distrusts, st.Distrust) || st.Folds <= 0 {
		t.Fatalf("OpenStats = %+v, want the record defeated and the repairs run", st)
	}
	db.SetFoldCase(bySegment(fullFold))
	if got, err := db.Spelling(sh.ID, "PLÄNE/a.txt", ""); err != nil || got != "Pläne/a.txt" {
		t.Fatalf("Spelling = %q, %v, want the renamed folder's spelling", got, err)
	}
}

// The share store's part of this tree's clean-close record never outlives
// a run of the older release: its serving open takes the record, its
// reader ignores the field, and the record it writes at its own clean close
// holds none, so this tree's next open hands no volume on.
func TestTheRollbackReleaseDropsTheVolumeRecord(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	if recorded, err := db.CloseClean(json.RawMessage(`{"v":1,"stageShares":["abcdefghjk"]}`)); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
	}
	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open of a record holding a volume: %v", olderrelease.Version, err)
	}
	if _, err := os.Stat(filepath.Join(dir, CleanCloseFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("server %s left the record in place while serving: %v", olderrelease.Version, err)
	}
	if recorded, err := prev.CloseClean(); err != nil || !recorded {
		t.Fatalf("server %s CloseClean = %v, %v, want a record", olderrelease.Version, recorded, err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if st := db.OpenStats(); st.Volume != nil {
		t.Fatalf("OpenStats = %+v, want no volume after the older release served", st)
	}
}

// The activity spans are a table the older release never names. It
// opens, serves and edits a volume holding them, signing out a computer
// that has spans and deleting an account whose computer has some, and this
// tree reads back the spans of the computers still signed in, with the
// signed-out ones' gone through the cascade.
func TestTheRollbackReleaseServesAVolumeWithSpans(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"owner", "alice", "bob"} {
		role := RoleUser
		if name == "owner" {
			role = RoleAdmin
		}
		if _, _, err := db.CreateUser(name, "pw-"+name, role, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	mint := func(name, label, platform string) (id, raw string) {
		t.Helper()
		raw, err := db.MintToken(name, label)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.w.Exec(`UPDATE tokens SET client_platform = ? WHERE sha256 = ?`, platform, TokenHash(raw)); err != nil {
			t.Fatal(err)
		}
		return tokenOf(t, db, name, TokenHash(raw)).ID, raw
	}
	mac, rawMac := mint("alice", "MacBook", "macos")
	pc, _ := mint("alice", "Windows PC", "windows")
	bobMac, _ := mint("bob", "iMac", "macos")
	for _, tok := range []string{mac, pc, bobMac} {
		if err := db.RecordActivitySpan(tok, now.Add(-10*time.Minute), now.Add(-5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	asIs, err := olderrelease.OpenAsIs(dir)
	if err != nil {
		t.Fatalf("server %s OpenAsIs: %v", olderrelease.Version, err)
	}
	if admins, err := asIs.AdminNames(); err != nil || !slices.Equal(admins, []string{"owner"}) {
		t.Fatalf("server %s admins: %v, %v", olderrelease.Version, admins, err)
	}
	if err := asIs.Close(); err != nil {
		t.Fatal(err)
	}
	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	client := olderrelease.ClientInfo{Version: olderrelease.Version, Platform: "macos"}
	if got, err := prev.UserByToken(rawMac, client); err != nil || got.Username != "alice" {
		t.Fatalf("server %s authenticates the Mac as %q: %v", olderrelease.Version, got.Username, err)
	}
	if err := prev.SetConsoleActivity(TokenHash(rawMac), &now); err != nil {
		t.Fatalf("server %s records the Mac's console activity: %v", olderrelease.Version, err)
	}
	if err := prev.RevokeToken("alice", pc); err != nil {
		t.Fatalf("server %s signs out a computer holding spans: %v", olderrelease.Version, err)
	}
	if _, err := prev.MintToken("alice", "Linux laptop"); err != nil {
		t.Fatalf("server %s mints a token: %v", olderrelease.Version, err)
	}
	if err := prev.DeleteUser("bob"); err != nil {
		t.Fatalf("server %s deletes an account whose computer holds spans: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	var dangling int
	if err := db.w.QueryRow(`SELECT count(*) FROM pragma_foreign_key_check`).Scan(&dangling); err != nil || dangling != 0 {
		t.Fatalf("foreign_key_check: %d dangling, %v", dangling, err)
	}
	for tok, want := range map[string]int{mac: 1, pc: 0, bobMac: 0} {
		var n int
		if err := db.w.QueryRow(`SELECT count(*) FROM activity_spans WHERE token_id = ?`, tok).Scan(&n); err != nil || n != want {
			t.Fatalf("token %s holds %d spans (%v), want %d", tok, n, err, want)
		}
	}
	if p, err := db.PresenceAt("alice", mac, now.Add(-7*time.Minute)); err != nil || p != PresenceSelf {
		t.Fatalf("the Mac's span reads back as %q, %v", p, err)
	}
	if err := db.RecordActivitySpan(mac, now.Add(-4*time.Minute), now); err != nil {
		t.Fatalf("this tree extends the span: %v", err)
	}
}

// A replace started before a rollback is bound to the secret it replaces:
// the older release turning the factor off and enrolling a new one
// leaves the pending value in a column it never names, and this tree's
// confirm then refuses it, so a stale pending secret never becomes the
// account's factor.
func TestAStalePendingReplaceCannotConfirm(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("alice", "pw-alice", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	enrolAt(t, db, "alice", now.Add(-time.Minute))
	pending, err := db.StartTOTPReplace("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if err := prev.DisableTOTP("alice"); err != nil {
		t.Fatalf("server %s turns the factor off: %v", olderrelease.Version, err)
	}
	enrolled, err := prev.StartTOTP("alice")
	if err != nil {
		t.Fatalf("server %s starts an enrolment: %v", olderrelease.Version, err)
	}
	if _, err := prev.ConfirmTOTP("alice", codeAt(t, enrolled, now), now); err != nil {
		t.Fatalf("server %s confirms it: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	later := now.Add(time.Minute)
	if _, err := db.ConfirmTOTPReplace("alice", codeAt(t, pending, later), later); !errors.Is(err, ErrTOTPNotPending) {
		t.Fatalf("confirming the stale pending secret: %v, want ErrTOTPNotPending", err)
	}
	if err := db.VerifySecondFactor("alice", codeAt(t, enrolled, later), later); err != nil {
		t.Fatalf("the factor the older release enrolled: %v", err)
	}
}

// The older release signs in, and checks a step-up, on a row holding a
// pending replace, by the factor the account has; and a replace it only
// signed in across still confirms here.
func TestTheRollbackReleaseSignsInWithAPendingRowPresent(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("alice", "pw-alice", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	old := enrolAt(t, db, "alice", now.Add(-2*time.Minute))
	codes, err := db.ResetRecoveryCodes("alice")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := db.StartTOTPReplace("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	u, err := prev.User("alice")
	if err != nil || !u.TwoFactorEnabled() {
		t.Fatalf("server %s reads alice: enabled=%v, %v", olderrelease.Version, u.TwoFactorEnabled(), err)
	}
	if _, err := prev.MintTokenIfPasswordIs("alice", "Mac", u.PasswordHash, codeAt(t, pending, now), now); !errors.Is(err, olderrelease.ErrTOTPInvalid) {
		t.Fatalf("server %s signs in with the pending secret's code: %v, want ErrTOTPInvalid", olderrelease.Version, err)
	}
	if _, err := prev.MintTokenIfPasswordIs("alice", "Mac", u.PasswordHash, codeAt(t, old, now), now); err != nil {
		t.Fatalf("server %s signs in with the account's factor: %v", olderrelease.Version, err)
	}
	if err := prev.VerifySecondFactor("alice", codes[0], now); err != nil {
		t.Fatalf("server %s takes a recovery code: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	later := now.Add(time.Minute)
	if _, err := db.ConfirmTOTPReplace("alice", codeAt(t, pending, later), later); err != nil {
		t.Fatalf("the replace confirms after the rollback signed in: %v", err)
	}
}

// The search index is current when the older release creates, renames and
// fills a share on a volume holding it: it does not name the index, SQLite
// maintains it, and this tree's search reads the new name and bytes from it.
func TestTheOlderReleaseKeepsTheSearchIndexCurrent(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if !hasObject(t, dir, "index", "shares_owner_search") {
		t.Fatal("the volume lacks the search index")
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	made, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Harbor", Owner: "alice",
		Files: []olderrelease.PendingFile{{Path: "a.txt", Size: 5}}})
	if err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	if _, err := prev.UpdateShare(made.ID, olderrelease.UpdateOptions{SetName: true, Name: "Sunset Harbor"}); err != nil {
		t.Fatalf("server %s renames the share: %v", olderrelease.Version, err)
	}
	if _, err := prev.CommitFile(olderrelease.CommitInput{ShareID: made.ID, Path: "a.txt", Size: 5, Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits a file: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	page, err := db.List(ListQuery{Owner: "alice", Name: "sunset"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.TotalBytes != 5 || len(page.Shares) != 1 || page.Shares[0].ID != made.ID {
		t.Fatalf("search after server %s wrote: %+v", olderrelease.Version, page)
	}
	if page, _ := db.List(ListQuery{Owner: "alice", Name: "harbor"}); page.Total != 1 {
		t.Fatalf("the old name still matches or the new one is lost: %+v", page)
	}
	var integrity string
	if err := db.read(func(tx *sql.Tx) error { return tx.QueryRow(`PRAGMA integrity_check`).Scan(&integrity) }); err != nil || integrity != "ok" {
		t.Fatalf("integrity_check = %q, %v", integrity, err)
	}
}

// DropRetired drops files_sha, the index of committed files' hashes that no
// statement reads, from a volume an older release made with it, once:
// neither the serving open nor an operator open drops it. The previous
// release then still serves the volume without it, committing a file with a
// hash, and the volume checks clean.
func TestDropRetiredDropsTheUnreadHashIndex(t *testing.T) {
	dir := t.TempDir()
	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	// The index as the releases that made it declared it.
	if !hasObject(t, dir, "index", "files_sha") {
		execRawMeta(t, dir, `CREATE INDEX files_sha ON files(sha256) WHERE sha256 IS NOT NULL`)
	}

	db, err := OpenAsIs(dir)
	if err != nil {
		t.Fatalf("OpenAsIs: %v", err)
	}
	db.Close()
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasObject(t, dir, "index", "files_sha") {
		t.Fatal("an open dropped files_sha before DropRetired")
	}
	mustUser(t, db, "alice")
	if n, err := db.DropRetired(); err != nil || n != 1 {
		t.Fatalf("DropRetired = %d, %v; want 1", n, err)
	}
	if hasObject(t, dir, "index", "files_sha") {
		t.Fatal("DropRetired left files_sha")
	}
	if n, err := db.DropRetired(); err != nil || n != 0 {
		t.Fatalf("DropRetired again = %d, %v; want 0", n, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err = olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open after the drop: %v", olderrelease.Version, err)
	}
	made, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Harbor", Owner: "alice",
		Files: []olderrelease.PendingFile{{Path: "a.txt", Size: 5}}})
	if err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	if _, err := prev.CommitFile(olderrelease.CommitInput{ShareID: made.ID, Path: "a.txt", Size: 5,
		SHA256: strings.Repeat("ab", 32), Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits a file: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	if hasObject(t, dir, "index", "files_sha") {
		t.Fatalf("server %s re-created files_sha", olderrelease.Version)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	var integrity string
	if err := db.read(func(tx *sql.Tx) error { return tx.QueryRow(`PRAGMA integrity_check`).Scan(&integrity) }); err != nil || integrity != "ok" {
		t.Fatalf("integrity_check = %q, %v", integrity, err)
	}
}

// A volume holding company-login rows is served by the older release: it
// lists the accounts, refuses a password against a provider-only account's
// hash, serves a kept web session an active directory took the limits off,
// creates a share, and this tree reads every row back unchanged, the login's
// SCIM token, its userName match and its pushed users and group included,
// and reads the saml login with its metadata, its SCIM match and the details
// waiting in its pending slot.
func TestTheOlderReleaseServesAVolumeWithLoginTables(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("alice", "pw-alice", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("carol", "pw-carol", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE users SET password_hash = '!provider', sign_in_off_at = 1700000000 WHERE username = 'carol'`,
		`INSERT INTO login_providers (id, kind, label, issuer, client_id, client_secret_sealed, roster_token_sealed, enterprise_id,
			auto_create, default_quota_bytes, default_groups, enabled, created_at, verified_at, pending_credentials_sealed,
			redirect_url, needs_redirect, match_done, setup_link_hash, setup_link_expires_at, unknown_since)
			VALUES ('p1', 'slack', 'Acme', 'https://slack.com', 'cid', x'0102', x'0304', 'E1', 1, 1000, 'g1', 1, 1700000001,
			1700000002, x'05', 'https://x/cb', 'https://y/cb', 1, 'hash1', 1700000003, 1700000004)`,
		`INSERT INTO login_providers (id, kind, label, issuer, client_id, client_secret_sealed, default_quota_bytes, enabled,
			created_at, verified_at, pending_credentials_sealed, settings)
			VALUES ('p2', 'okta', 'Okta', 'https://acme.okta.test', 'cid2', x'0708', 1000, 0, 1700000011, 1700000012, x'09',
			'{"requiredClaim":"groups","requiredValue":"hd","scimMatch":"userName"}')`,
		`INSERT INTO login_provider_tenants (provider_id, tenant, label) VALUES ('p2', 'acme.okta.test', 'Acme')`,
		`INSERT INTO login_provider_tenants (provider_id, tenant, label) VALUES ('p1', 'T1', 'Acme team')`,
		`INSERT INTO user_identities (provider_id, subject, username, email, display_name, bound_at, last_check_at, last_check)
			VALUES ('p1', 'U1', 'carol', 'carol@acme.test', 'Carol', 1700000005, 1700000006, 'ok')`,
		`INSERT INTO login_picks (provider_id, subject, display_name, email, quota_bytes, picked_by, picked_at, messaged_at)
			VALUES ('p1', 'U2', 'Dan', 'dan@acme.test', 500, 'alice', 1700000007, 1700000008)`,
		`INSERT INTO login_starts (id, provider_id, state_hash, nonce, pkce_verifier_sealed, purpose, username, keep,
			verified_subject, verified_email, verified_name, next_step, created_at, expires_at)
			VALUES ('s1', 'p1', 'sh1', 'n1', x'06', 'sign-in', 'alice', 1, 'U3', 'e@acme.test', 'Eve', 'choose', 1700000009, 1700000010)`,
	} {
		if _, err := db.w.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// dora signs in with the okta login alone; her kept session is limited
	// while the login's directory is connecting and unlimited again when it
	// is active.
	now := time.Now()
	if _, _, err := db.CreateUser("dora", "pw-dora", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	execRaw(t, db, `UPDATE users SET password_hash = '!provider' WHERE username = 'dora'`)
	execRaw(t, db, `INSERT INTO user_identities (provider_id, subject, username, bound_at) VALUES ('p2', 'D1', 'dora', 1700000013)`)
	session, err := db.MintWebSession("dora", "Web browser", true, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The okta login's directory pushes three people and a group of two
	// while it is connecting.
	if err := db.SetSCIMToken("p2", "scim-hash", now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.TouchSCIM("p2", now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var pushed []string
	for _, in := range []SCIMUserInput{{UserName: "D1", ExternalID: "x-dora", DisplayName: "Dora"},
		{UserName: "erin@acme.test", Email: "erin@acme.test"}, {UserName: "finn@acme.test", Active: new(bool)}} {
		u, _, err := db.SCIMCreateUser("p2", in, now.Add(-2*time.Minute), AnySCIMToken)
		if err != nil {
			t.Fatal(err)
		}
		pushed = append(pushed, u.ID)
	}
	if _, _, err := db.SCIMCreateGroup("p2", SCIMGroupInput{DisplayName: "Sales", ExternalID: "g-sales", Members: pushed[:2]},
		now.Add(-2*time.Minute), AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{DirectoryActive, DirectoryConnecting, DirectoryActive} {
		if err := db.SetDirectoryState("p2", state, now.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if tok := tokenNamedIn(t, mustUserRow(t, db, "dora"), WebSessionHash(session)); tok.Limited || tok.RenewAt != nil {
		t.Fatalf("dora's session after the activation: limited %v, renewAt %v", tok.Limited, tok.RenewAt)
	}
	// A saml login adopted its details (the provider's metadata and the SCIM
	// match in settings), its metadata was refreshed, and new details wait in
	// its pending slot.
	execRaw(t, db, `INSERT INTO login_providers (id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES ('p3', 'saml', '', '', 1000, 1700000021)`)
	if err := db.SavePendingCredentials("p3", samlPending()); err != nil {
		t.Fatal(err)
	}
	proven, err := db.PendingCredentials("p3")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AdoptPendingCredentials("p3", Adoption{Proven: proven}, loginNow); err != nil {
		t.Fatal(err)
	}
	refreshed := *samlPending().Settings.SAML
	refreshed.Certificates, refreshed.FetchedAt = []string{"Y2VydC10d28="}, 1795086400
	if err := db.RefreshSAMLMetadata("p3", loginNow, samlEntity, refreshed, nil); err != nil {
		t.Fatal(err)
	}
	waiting := samlPending()
	waiting.Label = "Waiting"
	if err := db.SavePendingCredentials("p3", waiting); err != nil {
		t.Fatal(err)
	}
	rows := func(db *DB) []string {
		t.Helper()
		var out []string
		for _, q := range []string{
			`SELECT quote(id)||quote(kind)||quote(label)||quote(issuer)||quote(client_id)||quote(client_secret_sealed)||quote(roster_token_sealed)||quote(enterprise_id)||quote(auto_create)||quote(default_quota_bytes)||quote(default_groups)||quote(enabled)||quote(created_at)||quote(verified_at)||quote(pending_credentials_sealed)||quote(redirect_url)||quote(needs_redirect)||quote(match_done)||quote(setup_link_hash)||quote(setup_link_expires_at)||quote(unknown_since)||quote(settings)||quote(directory_state)||quote(scim_token_hash)||quote(scim_token_at)||quote(scim_last_request_at) FROM login_providers ORDER BY id`,
			`SELECT quote(provider_id)||quote(id)||quote(external_id)||quote(user_name)||quote(user_name_fold)||quote(display_name)||quote(given_name)||quote(family_name)||quote(formatted)||quote(email)||quote(active)||quote(subject)||quote(state)||quote(inactive_since)||quote(created_at)||quote(modified_at)||quote(conflict_reason) FROM scim_users ORDER BY provider_id, id`,
			`SELECT quote(provider_id)||quote(id)||quote(external_id)||quote(display_name)||quote(display_fold)||quote(group_id)||quote(created_at)||quote(modified_at) FROM scim_groups ORDER BY provider_id, id`,
			`SELECT quote(provider_id)||quote(scim_group_id)||quote(scim_user_id) FROM scim_group_members ORDER BY provider_id, scim_group_id, scim_user_id`,
			`SELECT quote(username)||quote(kind)||quote(keep)||quote(limited) FROM tokens ORDER BY username, id`,
			`SELECT quote(provider_id)||quote(tenant)||quote(label) FROM login_provider_tenants`,
			`SELECT quote(provider_id)||quote(subject)||quote(username)||quote(email)||quote(display_name)||quote(bound_at)||quote(last_check_at)||quote(last_check) FROM user_identities`,
			`SELECT quote(provider_id)||quote(subject)||quote(display_name)||quote(email)||quote(quota_bytes)||quote(picked_by)||quote(picked_at)||quote(messaged_at) FROM login_picks`,
			`SELECT quote(id)||quote(provider_id)||quote(state_hash)||quote(nonce)||quote(pkce_verifier_sealed)||quote(purpose)||quote(username)||quote(keep)||quote(verified_subject)||quote(verified_email)||quote(verified_name)||quote(next_step)||quote(created_at)||quote(expires_at) FROM login_starts`,
			`SELECT quote(username)||quote(password_hash)||quote(sign_in_off_at) FROM users ORDER BY username`,
		} {
			r, err := db.w.Query(q)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			for r.Next() {
				var s string
				if err := r.Scan(&s); err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			r.Close()
		}
		return out
	}
	before := rows(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	users, err := prev.Users()
	if err != nil || len(users) != 3 {
		t.Fatalf("server %s lists %d accounts: %v", olderrelease.Version, len(users), err)
	}
	if _, err := prev.Authenticate("carol", "any password"); !errors.Is(err, olderrelease.ErrBadCredentials) {
		t.Fatalf("server %s authenticates the provider-only account: %v", olderrelease.Version, err)
	}
	if u, _, err := prev.UserByWebSession(session, olderrelease.ClientInfo{}, now, true); err != nil || u.Username != "dora" {
		t.Fatalf("server %s serves the session the directory unlimited = %q, %v", olderrelease.Version, u.Username, err)
	}
	if _, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Notes", Owner: "alice",
		Files: []olderrelease.PendingFile{{Path: "notes.txt", Size: 2}}}); err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	if after := rows(db); !slices.Equal(before, after) {
		t.Fatalf("rows changed across the rollback:\n before %q\n after  %q", before, after)
	}
	if p, err := db.LoginProvider("p2"); err != nil || p.Settings.SCIMMatch != SCIMMatchUserName || p.SCIMTokenAt == nil {
		t.Fatalf("the okta login after the rollback: %+v, %v", p, err)
	}
	if p, err := db.LoginProvider("p3"); err != nil || p.Kind != "saml" || !p.HasCredentials || !p.HasPending ||
		p.Settings.SCIMMatch != SCIMMatchUserName || !reflect.DeepEqual(p.Settings.SAML, &refreshed) {
		t.Fatalf("the saml login after the rollback: %+v, %v", p, err)
	}
	if pend, err := db.PendingCredentials("p3"); err != nil || !pendingEqual(pend, waiting) {
		t.Fatalf("the saml login's waiting details after the rollback: %+v, %v", pend, err)
	}
	if people, _, err := db.SCIMPeople("p2", "", "", 10); err != nil || len(people) != 3 {
		t.Fatalf("the pushed people after the rollback: %d, %v", len(people), err)
	}
	var dangling int
	if err := db.w.QueryRow(`SELECT count(*) FROM pragma_foreign_key_check`).Scan(&dangling); err != nil || dangling != 0 {
		t.Fatalf("foreign_key_check: %d dangling, %v", dangling, err)
	}
}

// A volume holding sharing rows is served by the older release: it lists
// the owner's share and none for the other account, and deleting an account
// or a share cascades its grant, membership, notice and event rows.
func TestTheOlderReleaseServesAVolumeWithSharingTables(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "bob"} {
		if _, _, err := db.CreateUser(n, "pw-"+n, RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	share, err := db.CreateShare(CreateOptions{Name: "Notes", Owner: "alice",
		Files: []PendingFile{{Path: "notes.txt", Size: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	kept, err := db.CreateShare(CreateOptions{Name: "Kept", Owner: "alice",
		Files: []PendingFile{{Path: "kept.txt", Size: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE shares SET grant_gen = 5 WHERE id = '` + kept.ID + `'`,
		`INSERT INTO groups (id, name, name_fold, builtin, enabled, provider_id, external_id, created_by, created_at)
			VALUES ('g1', 'Team', 'team', NULL, 1, NULL, 'ext1', 'alice', 1700000000000000000)`,
		`INSERT INTO group_members (group_id, username, added_at, added_by) VALUES ('g1', 'alice', 1700000000000000001, 'alice'), ('g1', 'bob', 1700000000000000002, 'alice')`,
		`INSERT INTO share_user_grants (share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
			VALUES ('` + share.ID + `', 'bob', 1, 0, 0, 'alice', 1700000000000000003)`,
		`INSERT INTO share_group_grants (share_id, group_id, can_add, can_edit, can_share, granted_by, granted_at)
			VALUES ('` + share.ID + `', 'g1', 1, 1, 0, 'alice', 1700000000000000004)`,
		`INSERT INTO share_events (share_id, seq, at, actor, action, detail) VALUES ('` + share.ID + `', 1, 1700000000000000005, 'alice', 'grant', '{}')`,
		`INSERT INTO grant_changes (grantee, share_id, kind, at, notify, actor) VALUES ('bob', '` + share.ID + `', 'grant', 1700000000000000006, 1, 'alice')`,
		`INSERT INTO share_notices (share_id, username, kind, actor, slack, at) VALUES ('` + share.ID + `', 'bob', 'added', 'alice', 1, 1700000000000000007)`,
		`UPDATE shares SET grant_gen = 3 WHERE id = '` + share.ID + `'`,
	} {
		if _, err := db.w.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if page, err := prev.List(olderrelease.ListQuery{Owner: "bob"}); err != nil || len(page.Shares) != 0 {
		t.Fatalf("server %s lists %d shares for the grantee: %v", olderrelease.Version, len(page.Shares), err)
	}
	if page, err := prev.List(olderrelease.ListQuery{Owner: "alice"}); err != nil || len(page.Shares) != 2 {
		t.Fatalf("server %s lists %d shares for the owner: %v", olderrelease.Version, len(page.Shares), err)
	}
	if err := prev.DeleteUser("bob"); err != nil {
		t.Fatalf("server %s deletes the grantee: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	// alice's memberships of g1 and of Everyone stay. The journal holds the
	// grant row and the marker of this open (restartGrantFeed).
	for table, want := range map[string]int{"group_members": 2, "share_user_grants": 0, "share_notices": 0, "share_group_grants": 1, "share_events": 1, "grant_changes": 2} {
		if n := countRows(t, db, `SELECT count(*) FROM `+table); n != want {
			t.Fatalf("after deleting the grantee %s holds %d rows, want %d", table, n, want)
		}
	}
	if n := countRows(t, db, `SELECT count(*) FROM grant_changes WHERE actor = 'alice'`); n != 1 {
		t.Fatalf("the grant row's actor after server %s served the volume: %d rows name alice, want 1", olderrelease.Version, n)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err = olderrelease.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := prev.DeleteShare(share.ID); err != nil {
		t.Fatalf("server %s deletes the share: %v", olderrelease.Version, err)
	}
	if _, err := prev.UpdateShare(kept.ID, olderrelease.UpdateOptions{SetName: true, Name: "Kept, renamed"}); err != nil {
		t.Fatalf("server %s edits a share: %v", olderrelease.Version, err)
	}
	if _, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Written", Owner: "alice",
		Files: []olderrelease.PendingFile{{Path: "w.txt", Size: 2}}}); err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for table, want := range map[string]int{"group_members": 2, "share_group_grants": 0, "share_events": 0, "grant_changes": 3} {
		if n := countRows(t, db, `SELECT count(*) FROM `+table); n != want {
			t.Fatalf("after deleting the share %s holds %d rows, want %d", table, n, want)
		}
	}
	if n := countRows(t, db, `SELECT count(*) FROM grant_changes WHERE grantee <> ''`); n != 1 {
		t.Fatalf("grant_changes holds %d rows beside the opens' markers, want the grant row", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM groups WHERE id = 'g1'`); n != 1 {
		t.Fatalf("the group is gone")
	}
	if n := countRows(t, db, `SELECT grant_gen FROM shares WHERE id = ?`, kept.ID); n != 5 {
		t.Fatalf("grant_gen of a share server %s kept = %d, want 5", olderrelease.Version, n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM shares WHERE name = 'Written' AND COALESCE(grant_gen, 0) = 0`); n != 1 {
		t.Fatalf("a share server %s wrote does not read grant_gen 0", olderrelease.Version)
	}
	if n := countRows(t, db, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("foreign_key_check: %d dangling", n)
	}
}

// A device token a company login signed in, and a device start parked with
// the app's request, are served by the older release: it authenticates
// the token as a device token, lists it among the account's devices and
// revokes another of them, and this tree reads both rows back unchanged.
func TestTheOlderReleaseServesProviderSignIns(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("anna", "pw-anna", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	p, err := db.CreateLoginProvider("slack", 1<<30, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderCredentials(p.ID, "client-1", "Example", "", []LoginTenant{{ID: "T1", Label: "Example"}},
		ProviderSecrets{ClientSecret: "s", RosterToken: "r"}, "", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("anna", "phone"); err != nil {
		t.Fatal(err)
	}
	_, raw, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: "Anna's MacBook", Platform: "macos"}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n-1", Purpose: "device", DeviceRequest: "r1"},
		"state-1", loginNow); err != nil {
		t.Fatal(err)
	}
	s, err := db.ConsumeLoginStart("state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	s.Username = "anna"
	if err := db.ParkLoginStart(s, "device", loginNow); err != nil {
		t.Fatal(err)
	}
	var providerID, phoneID string
	u, err := db.User("anna")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		if tok.SignInMethod == SignInMethodProvider {
			providerID = tok.ID
		} else {
			phoneID = tok.ID
		}
	}
	rows := func(db *DB) []string {
		t.Helper()
		var out []string
		for _, q := range []string{
			`SELECT quote(id)||quote(username)||quote(sha256)||quote(label)||quote(created_at)||quote(sign_in_method)||quote(client_platform)||quote(kind)||quote(via_token) FROM tokens WHERE id = '` + providerID + `'`,
			`SELECT quote(id)||quote(provider_id)||quote(state_hash)||quote(nonce)||quote(pkce_verifier_sealed)||quote(purpose)||quote(username)||quote(keep)||quote(next_step)||quote(created_at)||quote(expires_at)||quote(device_request) FROM login_starts`,
		} {
			r, err := db.w.Query(q)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			for r.Next() {
				var s string
				if err := r.Scan(&s); err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			r.Close()
		}
		if len(out) != 2 {
			t.Fatalf("read %d rows, want the token and the start", len(out))
		}
		return out
	}
	before := rows(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	got, err := prev.UserByToken(raw, olderrelease.ClientInfo{})
	if err != nil || got.Username != "anna" {
		t.Fatalf("server %s authenticates the provider token as %q: %v", olderrelease.Version, got.Username, err)
	}
	if tok := olderToken(t, got, providerID); tok.Kind != "" || tok.SignInMethod != "provider" || tok.ClientPlatform != "macos" {
		t.Fatalf("server %s reads the provider token as %+v", olderrelease.Version, tok)
	}
	listed, err := prev.User("anna")
	if err != nil || len(listed.Tokens) != 2 {
		t.Fatalf("server %s lists %d devices: %v", olderrelease.Version, len(listed.Tokens), err)
	}
	olderToken(t, listed, providerID)
	if err := prev.RevokeToken("anna", phoneID); err != nil {
		t.Fatalf("server %s revokes the other device: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	if after := rows(db); !slices.Equal(before, after) {
		t.Fatalf("rows changed across the rollback:\n before %q\n after  %q", before, after)
	}
	if n := countRows(t, db, `SELECT count(*) FROM tokens WHERE username = 'anna'`); n != 1 {
		t.Fatalf("anna holds %d tokens after the revoke, want the provider token alone", n)
	}
	if st, err := db.ParkedStart("state-1", "device", loginNow); err != nil || st.DeviceRequest != "r1" || st.Username != "anna" {
		t.Fatalf("the parked device start after the rollback = %+v, %v", st, err)
	}
	if got, err := db.UserByToken(raw, ClientInfo{}); err != nil || got.Username != "anna" {
		t.Fatalf("this tree authenticates the provider token as %q: %v", got.Username, err)
	}
}

// A volume holding sign-ins that end on a schedule (a device token with an
// end, a kept web session marked limited) is served by the previous
// release: it authenticates and lists both, and this tree reads their ends
// back unchanged.
func TestTheOlderReleaseListsLimitedSignIns(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("anna", "pw-anna", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	p, err := db.CreateLoginProvider("oidc", 1<<30, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderCredentials(p.ID, "client-1", "Example", "", []LoginTenant{{ID: "T1", Label: "Example"}},
		ProviderSecrets{ClientSecret: "s"}, "", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, rawDevice, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1",
		Label: "Anna's iPhone", Platform: "ios", Limited: limitedIf(true)}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, rawWeb, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "anna",
		Label: "Web browser", Keep: true, Limited: limitedIf(true)}, now)
	if err != nil {
		t.Fatal(err)
	}
	ends := func(db *DB) []string {
		t.Helper()
		var out []string
		r, err := db.w.Query(`SELECT quote(id)||quote(kind)||quote(expires_at)||quote(limited)||quote(keep) FROM tokens ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for r.Next() {
			var s string
			if err := r.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	before := ends(db)
	if len(before) != 2 {
		t.Fatalf("wrote %d token rows, want the device token and the session", len(before))
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if got, err := prev.UserByToken(rawDevice, olderrelease.ClientInfo{}); err != nil || got.Username != "anna" {
		t.Fatalf("server %s authenticates the limited device token as %q: %v", olderrelease.Version, got.Username, err)
	}
	if got, _, err := prev.UserByWebSession(rawWeb, olderrelease.ClientInfo{}, now.Add(time.Minute), false); err != nil || got.Username != "anna" {
		t.Fatalf("server %s reads the limited session as %q: %v", olderrelease.Version, got.Username, err)
	}
	listed, err := prev.User("anna")
	if err != nil || len(listed.Tokens) != 2 {
		t.Fatalf("server %s lists %d sign-ins: %v", olderrelease.Version, len(listed.Tokens), err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	if after := ends(db); !slices.Equal(before, after) {
		t.Fatalf("ends changed across the rollback:\n before %q\n after  %q", before, after)
	}
}

// A volume holding the daily sync's state (runs in login_syncs, a pick
// marked left, a group following a user group with its last sync and error)
// and a web session the company login signed in (sign_in_method 'provider')
// is served by the older release: it lists the accounts, authenticates
// and lists that session, creates and renames a share and deletes a member
// of the following group, and this tree reads every sync row and the
// session's row back unchanged and syncs the group again.
func TestTheOlderReleaseServesSyncState(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "bob", "carol"} {
		if _, _, err := db.CreateUser(n, "pw-"+n, RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := db.CreateLoginProvider("slack", 1<<30, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	readyProvider(t, db, p.ID)
	for _, s := range []string{"U1", "U2"} {
		if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: s, PickedBy: "alice", PickedAt: loginNow}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.MarkPicks(p.ID, []string{"U2"}, nil, loginNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	g, err := db.CreateGroup("Design", "alice", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "bob"} {
		if err := db.AddGroupMember(g.ID, n, "alice", loginNow); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S1", "@design"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", loginNow.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", loginNow.Add(2*time.Hour), "the user group is gone"); err != nil {
		t.Fatal(err)
	}
	run, err := db.StartSync(p.ID, loginNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	end := run.StartedAt.Add(time.Minute)
	run.FinishedAt, run.Complete, run.Members, run.SignedOut, run.PicksLeft, run.Error = &end, true, 40, 2, 1, "partial"
	if err := db.FinishSync(run); err != nil {
		t.Fatal(err)
	}
	if _, err := db.StartSync(p.ID, loginNow.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-alice", Username: "alice"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	signedIn := time.Now()
	_, rawWeb, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U-alice", Username: "alice",
		Label: "Firefox"}, signedIn)
	if err != nil {
		t.Fatal(err)
	}
	rows := func(db *DB) []string {
		t.Helper()
		var out []string
		for _, q := range []string{
			`SELECT quote(provider_id)||quote(started_at)||quote(finished_at)||quote(complete)||quote(members)||quote(signed_out)||quote(picks_left)||quote(error) FROM login_syncs ORDER BY started_at`,
			`SELECT quote(provider_id)||quote(subject)||quote(picked_at)||quote(messaged_at)||quote(left_at) FROM login_picks ORDER BY subject`,
			`SELECT quote(id)||quote(name)||quote(provider_id)||quote(external_id)||quote(external_label)||quote(synced_at)||quote(sync_error) FROM groups ORDER BY id`,
			`SELECT quote(id)||quote(username)||quote(sha256)||quote(label)||quote(created_at)||quote(kind)||quote(sign_in_method)||quote(expires_at) FROM tokens WHERE username = 'alice'`,
		} {
			r, err := db.w.Query(q)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			for r.Next() {
				var s string
				if err := r.Scan(&s); err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			r.Close()
		}
		if len(out) != 7 {
			t.Fatalf("read %d rows, want two runs, two picks, the group, Everyone and alice's session", len(out))
		}
		return out
	}
	before := rows(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if users, err := prev.Users(); err != nil || len(users) != 3 {
		t.Fatalf("server %s lists %d accounts: %v", olderrelease.Version, len(users), err)
	}
	got, tok, err := prev.UserByWebSession(rawWeb, olderrelease.ClientInfo{}, signedIn.Add(time.Minute), false)
	if err != nil || got.Username != "alice" || tok.Kind != olderrelease.TokenKindWeb || tok.SignInMethod != "provider" {
		t.Fatalf("server %s authenticates the company login's web session as %q, %+v: %v", olderrelease.Version, got.Username, tok, err)
	}
	if listed, err := prev.User("alice"); err != nil || len(listed.Tokens) != 1 || listed.Tokens[0].SignInMethod != "provider" {
		t.Fatalf("server %s lists alice's sessions as %+v: %v", olderrelease.Version, listed.Tokens, err)
	}
	share, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Notes", Owner: "alice",
		Files: []olderrelease.PendingFile{{Path: "notes.txt", Size: 2}}})
	if err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	if _, err := prev.UpdateShare(share.ID, olderrelease.UpdateOptions{SetName: true, Name: "Notes, renamed"}); err != nil {
		t.Fatalf("server %s edits a share: %v", olderrelease.Version, err)
	}
	if err := prev.DeleteUser("bob"); err != nil {
		t.Fatalf("server %s deletes a member of the following group: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	defer db.Close()
	if after := rows(db); !slices.Equal(before, after) {
		t.Fatalf("rows changed across the rollback:\n before %q\n after  %q", before, after)
	}
	if n := countRows(t, db, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("foreign_key_check: %d dangling", n)
	}
	if u, _, err := db.UserByWebSession(rawWeb, ClientInfo{}, signedIn.Add(2*time.Minute), false); err != nil || u.Username != "alice" {
		t.Fatalf("this tree authenticates the session after the rollback as %q: %v", u.Username, err)
	}
	grp, err := db.Group(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := grp; got.ProviderID != p.ID || got.ExternalID != "T1/S1" || got.ExternalLabel != "@design" || got.SyncedAt == nil ||
		!got.SyncedAt.Equal(loginNow.Add(time.Hour)) || got.SyncError != "the user group is gone" || got.Members != 1 {
		t.Fatalf("the following group after the rollback = %+v", got)
	}
	if pk, err := db.PickOf(p.ID, "U2"); err != nil || pk.LeftAt == nil || !pk.LeftAt.Equal(loginNow.Add(time.Hour)) {
		t.Fatalf("the pick that left after the rollback = %+v, %v", pk, err)
	}
	runs, err := db.SyncRuns(p.ID, 0)
	if err != nil || len(runs) != 2 || runs[1].Members != 40 || runs[1].Error != "partial" || runs[0].FinishedAt != nil {
		t.Fatalf("the sync runs after the rollback = %+v, %v", runs, err)
	}
	if added, removed, err := db.SyncGroupMembers(g.ID, p.ID, "T1/S1", []string{"alice", "carol"}, loginNow.Add(3*time.Hour)); err != nil ||
		len(added) != 1 || len(removed) != 0 {
		t.Fatalf("syncing the group after the rollback = %v, %v, %v", added, removed, err)
	}
}

// A pending row's declarer survives the older release: it declares and
// commits rows beside one this tree recorded a grantee's declarer on, and
// afterwards a row it declared names nobody, so a grantee holding Add takes
// neither it nor the row it committed, while the declarer's own pending row
// is still theirs to fill.
func TestTheOlderReleaseWritesPendingRowsBesideADeclarer(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	seedUsers(t, db, "alice", "bob")
	if err := db.SetWhoSeesWhom(WhoEveryone, at); err != nil {
		t.Fatal(err)
	}
	s := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}))
	bob := Rights{Add: true}.HeldBy("bob")
	for _, p := range []string{"bobs.txt", "committed.txt"} {
		if _, err := db.DeclareFileAs(s.ID, p, 1, &bob); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if _, err := prev.CommitFile(olderrelease.CommitInput{ShareID: s.ID, Path: "committed.txt", Size: 1, SHA256: "x", Mime: "text/plain"}); err != nil {
		t.Fatalf("server %s commits a row this tree declared for a grantee: %v", olderrelease.Version, err)
	}
	if _, err := prev.DeclareFile(s.ID, "prev.txt", 1); err != nil {
		t.Fatalf("server %s declares a row: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if n := countRows(t, db, `SELECT count(*) FROM files WHERE share_id = ? AND path = 'prev.txt' AND pending = 1 AND declared_by IS NULL`, s.ID); n != 1 {
		t.Fatalf("the row server %s declared names a declarer", olderrelease.Version)
	}
	for _, p := range []string{"prev.txt", "committed.txt"} {
		if _, err := db.DeclareFileAs(s.ID, p, 1, &bob); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("bob with Add declaring %s after server %s wrote it: %v, want ErrNotAllowed", p, olderrelease.Version, err)
		}
	}
	if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "bobs.txt", Size: 1, SHA256: "x", Mime: "text/plain", Rights: &bob}); err != nil {
		t.Fatalf("bob committing his own pending row after server %s served the volume: %v", olderrelease.Version, err)
	}
}

// sharedVolume is a volume this tree wrote: alice's share "Notes" shared
// with bob (Share) by a grant made with Notify on, with who sees whom
// everyone, and carol.
func sharedVolume(t *testing.T) (dir string, db *DB, share Share) {
	t.Helper()
	dir = t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "bob", "carol"} {
		if _, _, err := db.CreateUser(n, "pw-"+n, RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetWhoSeesWhom(WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	share, err = db.CreateShare(CreateOptions{Name: "Notes", Owner: "alice", Files: []PendingFile{{Path: "notes.txt", Size: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, res, err := db.PutGrants(share.ID, []GrantInput{{Kind: GrantUser, Name: "bob", Rights: Rights{Share: true}}},
		GrantOpts{By: "alice", Notify: true}); err != nil || res[0].Outcome != GrantAdded {
		t.Fatalf("PutGrants = %+v, %v", res, err)
	}
	return dir, db, share
}

// closeFor closes db, cleanly (with its record) when clean.
func closeFor(t *testing.T, clean bool, closeClean func() (bool, error), closeDB func() error) {
	t.Helper()
	if !clean {
		if err := closeDB(); err != nil {
			t.Fatal(err)
		}
		return
	}
	if recorded, err := closeClean(); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
	}
}

// The older release deletes a share this tree shared: its cascade takes
// the grants and it writes no row to the grantee journal, which it does not
// know. When this tree serves the volume again, a grantee's cursor from
// before answers a reset, whether the older release closed cleanly (its
// record is of an older repair generation) or not, and the walk that
// follows no longer lists the share, which the count no longer counts. A
// close and open of this tree alone ends no cursor.
func TestAShareTheOlderReleaseDeletedLeavesItsGranteesFeeds(t *testing.T) {
	for _, clean := range []bool{false, true} {
		dir, db, share := sharedVolume(t)
		first := grantSince(t, db, "", "bob")
		if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); !first.Reset || !slices.Equal(sharedIDs(rows), []string{share.ID}) {
			t.Fatalf("bob's first read = %+v and walk = %v, want a reset and the share", first, sharedIDs(rows))
		}
		if n := sharedCount(t, db, "bob"); n != 1 {
			t.Fatalf("bob's count = %d, want the share", n)
		}
		cursor := first.Next
		if b := grantSince(t, db, cursor, "bob"); b.Reset || len(b.Changes) != 0 {
			t.Fatalf("bob's feed from his cursor = %+v, want nothing new", b)
		}
		closeFor(t, clean, func() (bool, error) { return db.CloseClean(nil) }, db.Close)

		prev, err := olderrelease.Open(dir)
		if err != nil {
			t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
		}
		if err := prev.DeleteShare(share.ID); err != nil {
			t.Fatalf("server %s deletes the share: %v", olderrelease.Version, err)
		}
		closeFor(t, clean, prev.CloseClean, prev.Close)

		db, err = Open(dir)
		if err != nil {
			t.Fatalf("this tree reopens the volume: %v", err)
		}
		if st := db.OpenStats(); st.Trusted || (clean && st.Distrust != fmt.Sprintf("generation %d, this build repairs to %d", olderrelease.RepairGeneration, RepairGeneration)) {
			t.Fatalf("clean %v: OpenStats = %+v, want the older release's close not trusted", clean, st)
		}
		after := grantSince(t, db, cursor, "bob")
		if !after.Reset || len(after.Changes) != 0 {
			t.Fatalf("clean %v: bob's feed from the cursor of before = %+v, want a reset", clean, after)
		}
		if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 {
			t.Fatalf("bob's walk still lists %v", sharedIDs(rows))
		}
		if n := sharedCount(t, db, "bob"); n != 0 {
			t.Fatalf("bob's count still says %d", n)
		}
		if b := grantSince(t, db, after.Next, "bob"); b.Reset || len(b.Changes) != 0 {
			t.Fatalf("bob's feed after the walk = %+v, want nothing new", b)
		}
		// The feed goes on from there, and this tree's own clean close and
		// open ends no cursor.
		other, err := db.CreateShare(CreateOptions{Name: "Other", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := db.PutGrants(other.ID, []GrantInput{{Kind: GrantUser, Name: "bob"}}, GrantOpts{By: "alice"}); err != nil {
			t.Fatal(err)
		}
		if recorded, err := db.CloseClean(nil); err != nil || !recorded {
			t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
		}
		db, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st := db.OpenStats(); !st.Trusted {
			t.Fatalf("OpenStats = %+v, want this tree's own close trusted", st)
		}
		if b := grantSince(t, db, after.Next, "bob"); b.Reset || !slices.Equal(feedLines(b), []string{other.ID}) {
			t.Fatalf("bob's feed across this tree's own restart = %+v, want the new share", b)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// The older release deletes bob, whose rows in the grantee journal it
// does not retag, and an account named bob is created again. When this tree
// serves the volume again the new bob's feed holds none of the first bob's
// rows, from the first bob's cursor or from the start, and his walk lists
// nothing.
func TestAnAccountTheOlderReleaseRecreatedReadsNoneOfTheOldRows(t *testing.T) {
	dir, db, share := sharedVolume(t)
	cursor := grantSince(t, db, "", "bob").Next
	// A row after the first bob's cursor: carol's grant, which he made,
	// changes nothing for him, so alice narrows his own.
	no := false
	if _, err := db.PatchGrant(share.ID, GrantUser, "bob", RightsPatch{Share: &no}, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	if b := grantSince(t, db, cursor, "bob"); !slices.Equal(feedLines(b), []string{share.ID}) {
		t.Fatalf("the first bob's feed = %+v, want his share", b)
	}
	last := grantCursor(t, db)
	bobName := "Bob Archer"
	if _, err := db.UpdateUser("bob", Settings{DisplayName: &bobName}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if err := prev.DeleteUser("bob"); err != nil {
		t.Fatalf("server %s deletes bob: %v", olderrelease.Version, err)
	}
	if _, err := prev.CreateUser("bob", "another-person", olderrelease.RoleUser, olderrelease.Settings{}); err != nil {
		t.Fatalf("server %s creates bob again: %v", olderrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	if n := countRows(t, db, `SELECT count(*) FROM grant_changes WHERE grantee = 'bob' AND share_id = ?`, share.ID); n == 0 {
		t.Fatal("the journal holds no row under the name: the scenario is not the one meant")
	}
	if bob, err := db.User("bob"); err != nil || bob.DisplayName != "" {
		t.Fatalf("the recreated bob reads display name %q, %v; want none", bob.DisplayName, err)
	}
	for _, c := range []string{cursor, last, "0", ""} {
		if b := grantSince(t, db, c, "bob"); !b.Reset || len(b.Changes) != 0 {
			t.Fatalf("the new bob's feed from %q = %+v, want a reset and no row", c, b)
		}
	}
	head := grantCursor(t, db)
	if b := grantSince(t, db, head, "bob"); b.Reset || len(b.Changes) != 0 {
		t.Fatalf("the new bob's feed from the head = %+v, want nothing", b)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 {
		t.Fatalf("the new bob's walk lists %v", sharedIDs(rows))
	}
	if a := accessOf(t, db, share.ID, "bob"); a != (Access{}) {
		t.Fatalf("the new bob on the first bob's share = %+v, want nothing", a)
	}
	// A prune that removes the rows before the marker and keeps the marker
	// leaves the ended cursors ended.
	execRaw(t, db, `UPDATE grant_changes SET at = 1 WHERE grantee <> ''`)
	if n, err := db.PruneChanges(time.Now().Add(-time.Minute)); err != nil || n == 0 {
		t.Fatalf("PruneChanges = %d, %v, want the old rows pruned", n, err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM grant_changes`); n != 1 {
		t.Fatalf("the journal holds %d rows after the prune, want the marker", n)
	}
	for _, c := range []string{cursor, last} {
		if b := grantSince(t, db, c, "bob"); !b.Reset {
			t.Fatalf("after a prune the first bob's cursor %s reads %+v, want a reset", c, b)
		}
	}
}

// The record this tree leaves while it serves is, to the older release,
// a clean-close record of a generation that is not its own: a rollback
// after this tree's process was killed takes it, checks the file and runs
// its own repairs, serves and edits beside the run token it never reads,
// and closes with its own record. This tree's next open finds that record
// describing the file: it runs no check, owes the grantee feed's restart
// (the one repair that generation lacks), and takes no process's stop on
// trust.
func TestTheRollbackReleaseTakesTheOpenRecord(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "s", Owner: "alice"})
	if _, err := db.AddFolder(sh.ID, "Plans"); err != nil {
		t.Fatal(err)
	}
	run := db.OpenStats().Run
	// The process ends without a clean close: its open record stays.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := readRecord(t, dir); rec.Open == nil || rec.Open.Run != run {
		t.Fatalf("record %+v, want this tree's open record", rec)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open over an open record: %v", olderrelease.Version, err)
	}
	if _, err := os.Stat(filepath.Join(dir, CleanCloseFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("server %s left the open record in place while serving: %v", olderrelease.Version, err)
	}
	if st := prev.OpenStats(); st.Trusted || !st.Checked {
		t.Fatalf("server %s OpenStats = %+v, want the file checked", olderrelease.Version, st)
	}
	if _, err := prev.MoveEntries(sh.ID, "Plans", "Pläne"); err != nil {
		t.Fatalf("server %s renames a folder: %v", olderrelease.Version, err)
	}
	if recorded, err := prev.CloseClean(); err != nil || !recorded {
		t.Fatalf("server %s CloseClean = %v, %v, want a record", olderrelease.Version, recorded, err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	st := db.OpenStats()
	if st.Trusted || st.Checked || st.Skipped != skipCleanClose || st.PriorRun != "" ||
		st.Distrust != fmt.Sprintf("generation %d, this build repairs to %d", olderrelease.RepairGeneration, RepairGeneration) {
		t.Fatalf("OpenStats = %+v, want the check alone skipped after server %s closed cleanly", st, olderrelease.Version)
	}
	var restarts int
	if err := db.r.QueryRow(`SELECT count(*) FROM grant_changes WHERE grantee = '' AND kind = ?`, grantChangeReset).Scan(&restarts); err != nil {
		t.Fatal(err)
	}
	if restarts != 1 {
		t.Fatalf("the grantee feed holds %d restarts, want the one this open owes", restarts)
	}
	db.SetFoldCase(bySegment(fullFold))
	if got, err := db.Spelling(sh.ID, "PLÄNE/a.txt", ""); err != nil || got != "Pläne/a.txt" {
		t.Fatalf("Spelling = %q, %v, want the renamed folder's spelling", got, err)
	}
}

// Once the older release has served the volume and stopped without a
// clean close, nothing of this tree's earlier open record is left to
// trust: the next open checks the file and runs every repair, which keys
// a row written without a fold key.
func TestAfterTheRollbackReleaseCrashedNothingIsSkipped(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "s", Owner: "alice"})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	raw := rawDB(t, dir)
	if _, err := raw.Exec(`INSERT INTO files(share_id, path, slug, size, pending, declared_at) VALUES(?, 'Notes.TXT', 'slug-a', 1, 1, 0)`, sh.ID); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume: %v", err)
	}
	defer db.Close()
	if st := db.OpenStats(); st.Trusted || !st.Checked || st.Skipped != "" || st.PriorRun != "" || st.Distrust != "no record" {
		t.Fatalf("OpenStats = %+v, want checked for no record", st)
	}
	var key sql.NullString
	if err := db.r.QueryRow(`SELECT fold_key FROM files WHERE share_id = ? AND path = 'Notes.TXT'`, sh.ID).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if key.String != shareid.FoldPath("Notes.TXT") {
		t.Fatalf("fold_key = %q, want rekeyFolds' %q", key.String, shareid.FoldPath("Notes.TXT"))
	}
}

// The audit log is its own file, audit.db, beside hyperdrop.db, and three
// settings rows (api's auditLogKey, "audit_log", auditRetentionKey,
// "audit_retention_days", the retention in effect, and
// auditRetentionPendingKey, "audit_retention_pending", a lowered retention
// waiting to take effect). The older release opens, serves and edits a
// volume holding them, reads the switch and the retention in effect back,
// leaves the pending row as it is, and never touches the file; back on
// this tree, the log's heartbeat is older than auditlog.HeartbeatStale, so
// starting it writes the audit-gap from that heartbeat to the start.
func TestTheOlderReleaseServesAVolumeWithAnAuditLog(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("owner", "pw-owner", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("audit_log", fmt.Sprint(t0.UnixNano())); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("audit_retention_days", "120"); err != nil {
		t.Fatal(err)
	}
	pending := `{"days":30,"from":120,"eraseFrom":"2026-12-14T09:00:00Z","by":"owner"}`
	if err := db.SetSetting("audit_retention_pending", pending); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	clock := t0
	now := func() time.Time { return clock }
	l := auditlog.New(auditlog.Options{Dir: dir, Now: now})
	if err := l.Start(true, auditlog.KindOperator); err != nil {
		t.Fatal(err)
	}
	l.Close()
	auditPath := filepath.Join(dir, auditlog.FileName)
	before, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("this tree wrote no %s: %v", auditlog.FileName, err)
	}

	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", olderrelease.Version, err)
	}
	if _, err := prev.CreateUser("alice", "pw-alice", olderrelease.RoleUser, olderrelease.Settings{}); err != nil {
		t.Fatalf("server %s creates an account: %v", olderrelease.Version, err)
	}
	if _, err := prev.CreateShare(olderrelease.CreateOptions{Name: "Notes", Owner: "alice"}); err != nil {
		t.Fatalf("server %s creates a share: %v", olderrelease.Version, err)
	}
	if err := prev.SetSetting("webapp.fetchedFor", "1.4.0"); err != nil {
		t.Fatalf("server %s edits a setting: %v", olderrelease.Version, err)
	}
	if v, ok, err := prev.Setting("audit_log"); err != nil || !ok || v != fmt.Sprint(t0.UnixNano()) {
		t.Fatalf("server %s reads the switch as %q, %v: %v", olderrelease.Version, v, ok, err)
	}
	if v, ok, err := prev.Setting("audit_retention_days"); err != nil || !ok || v != "120" {
		t.Fatalf("server %s reads the retention as %q, %v: %v", olderrelease.Version, v, ok, err)
	}
	if v, ok, err := prev.Setting("audit_retention_pending"); err != nil || !ok || v != pending {
		t.Fatalf("server %s reads the pending retention as %q, %v: %v", olderrelease.Version, v, ok, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(auditPath)
	if err != nil || !slices.Equal(before, after) {
		t.Fatalf("server %s changed %s (%d bytes, was %d): %v", olderrelease.Version, auditlog.FileName, len(after), len(before), err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("this tree reopens the volume server %s served: %v", olderrelease.Version, err)
	}
	v, ok, err := db.Setting("audit_log")
	pv, pok, perr := db.Setting("audit_retention_pending")
	db.Close()
	if err != nil || !ok || v != fmt.Sprint(t0.UnixNano()) {
		t.Fatalf("the switch reads back as %q, %v: %v", v, ok, err)
	}
	if perr != nil || !pok || pv != pending {
		t.Fatalf("the pending retention reads back as %q, %v: %v", pv, pok, perr)
	}
	back := t0.Add(3 * time.Hour)
	clock = back
	l = auditlog.New(auditlog.Options{Dir: dir, Now: now})
	if err := l.Start(true, auditlog.KindOperator); err != nil {
		t.Fatal(err)
	}
	l.Close()
	s, err := auditlog.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	es, _, err := s.Query(auditlog.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || es[0].Action != auditlog.ActAuditGap || es[1].Action != auditlog.ActAuditOn {
		t.Fatalf("the log holds %+v, want audit-on then audit-gap", es)
	}
	g, ok := es[0].Detail.(auditlog.Gap)
	if !ok || !g.From.Equal(t0) || !g.To.Equal(back) || g.Why != auditlog.WhyNotRecording || es[0].ActorKind != auditlog.KindSystem {
		t.Fatalf("the gap is %+v by %s, want %s to %s, %q", es[0].Detail, es[0].ActorKind, t0, back, auditlog.WhyNotRecording)
	}
}
