package metadb

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/scim"
)

// scimNow is the clock the SCIM storage tests pass in.
var scimNow = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

// scimFixture is a microsoft login, verified and on, its directory connecting
// (a SCIM token set).
func scimFixture(t *testing.T, db *DB) LoginProvider {
	t.Helper()
	p := createKind(t, db, "microsoft")
	readyProvider(t, db, p.ID)
	if err := db.SetSCIMToken(p.ID, "hash-1", scimNow); err != nil {
		t.Fatal(err)
	}
	return p
}

func scimTrue() *bool  { v := true; return &v }
func scimFalse() *bool { v := false; return &v }

func mustSCIMUser(t *testing.T, db *DB, providerID string, in SCIMUserInput, now time.Time) SCIMUser {
	t.Helper()
	u, eff, err := db.SCIMCreateUser(providerID, in, now, AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMCreateUser(%+v) = %v", in, err)
	}
	if !scimEffectZero(eff) {
		t.Fatalf("a create while connecting had an effect: %+v", eff)
	}
	return u
}

func updateSCIMUser(t *testing.T, db *DB, providerID, id string, now time.Time, change func(*SCIMUserInput)) SCIMUser {
	t.Helper()
	u, eff, err := db.SCIMUpdateUser(providerID, id, func(in *SCIMUserInput) error { change(in); return nil }, now, AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMUpdateUser = %v", err)
	}
	if !scimEffectZero(eff) {
		t.Fatalf("an update while connecting had an effect: %+v", eff)
	}
	return u
}

func scimEffectZero(e SCIMEffect) bool {
	return e.Made == "" && e.Account == "" && e.Unbound == "" && !e.Ended && !e.Conflict && !e.Returned && len(e.Groups) == 0
}

func TestTheTokenMovesTheState(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := createKind(t, db, "microsoft")
	if _, _, err := db.SCIMTokenHolder(); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("holder before any token: %v", err)
	}
	if err := db.SetSCIMToken(p.ID, "hash-1", scimNow); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil || got.DirectoryState != DirectoryConnecting || got.SCIMTokenAt == nil || !got.SCIMTokenAt.Equal(scimNow) {
		t.Fatalf("after the token: state %q, token at %v, %v", got.DirectoryState, got.SCIMTokenAt, err)
	}
	if id, hash, err := db.SCIMTokenHolder(); err != nil || id != p.ID || hash != "hash-1" {
		t.Fatalf("holder = %q %q %v", id, hash, err)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "hash-1") {
		t.Fatalf("the login read carries the token's hash: %+v", got)
	}
	if err := db.SetDirectoryState(p.ID, DirectoryActive, scimNow); err != nil {
		t.Fatal(err)
	}
	later := scimNow.Add(time.Hour)
	if err := db.SetSCIMToken(p.ID, "hash-2", later); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.DirectoryState != DirectoryActive || !got.SCIMTokenAt.Equal(later) {
		t.Fatalf("a second token while active: state %q, token at %v", got.DirectoryState, got.SCIMTokenAt)
	}
	if _, hash, _ := db.SCIMTokenHolder(); hash != "hash-2" {
		t.Fatalf("the second token did not replace the first: %q", hash)
	}
	if err := db.RevokeSCIMToken(p.ID, later); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.DirectoryState != "" || got.SCIMTokenAt != nil {
		t.Fatalf("after the revoke: state %q, token at %v", got.DirectoryState, got.SCIMTokenAt)
	}
	if _, _, err := db.SCIMTokenHolder(); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("holder after the revoke: %v", err)
	}
	if err := db.RevokeSCIMToken(p.ID, later); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("a revoke with no token: %v", err)
	}
	if err := db.SetSCIMToken("nope", "h", later); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("a token for no login: %v", err)
	}
}

// The last request is stamped at most once a minute.
func TestTouchSCIMStampsOnceAMinute(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	if err := db.TouchSCIM(p.ID, scimNow); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{scimNow.Add(30 * time.Second), scimNow.Add(time.Minute + time.Second)} {
		if err := db.TouchSCIM(p.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := db.LoginProvider(p.ID)
	if want := scimNow.Add(time.Minute + time.Second); got.SCIMLastRequestAt == nil || !got.SCIMLastRequestAt.Equal(want) {
		t.Fatalf("last request = %v, want %v", got.SCIMLastRequestAt, want)
	}
	writes := db.writeCount()
	if err := db.TouchSCIM(p.ID, scimNow.Add(70*time.Second)); err != nil {
		t.Fatal(err)
	}
	if db.writeCount() != writes {
		t.Fatal("a touch inside the minute took the write lock")
	}
	if err := db.TouchSCIM("nope", scimNow); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("a touch of no login: %v", err)
	}
}

func TestCreateStoresARow(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "alice@acme.example", ExternalID: "oid-alice",
		DisplayName: "Alice", GivenName: "Alice", FamilyName: "Liddell", Email: "alice@acme.example"}, scimNow)
	if !scim.ValidID(u.ID) || !u.Active || u.Subject != "oid-alice" || u.State != SCIMStateOK || !u.CreatedAt.Equal(scimNow) ||
		!u.ModifiedAt.Equal(scimNow) || u.InactiveSince != nil || u.Username != "" || u.FamilyName != "Liddell" {
		t.Fatalf("created row = %+v", u)
	}
	if got, err := db.SCIMUser(p.ID, u.ID); err != nil || got != u {
		t.Fatalf("read back %+v, %v; want %+v", got, err, u)
	}
	found, total, err := db.SCIMUsers(p.ID, SCIMFilter{Attr: "userName", Value: "ALICE@acme.example"}, 1, 100)
	if err != nil || total != 1 || len(found) != 1 || found[0].ID != u.ID {
		t.Fatalf("userName filter = %+v, %d, %v", found, total, err)
	}
	if found, total, err := db.SCIMUsers(p.ID, SCIMFilter{Attr: "externalId", Value: "x"}, 1, 100); err != nil || total != 0 || len(found) != 0 {
		t.Fatalf("externalId filter = %+v, %d, %v", found, total, err)
	}
	if found, total, _ := db.SCIMUsers(p.ID, SCIMFilter{Attr: "externalId", Value: "oid-alice"}, 1, 100); total != 1 || found[0].ID != u.ID {
		t.Fatalf("externalId filter = %+v, %d", found, total)
	}
	if found, total, _ := db.SCIMUsers(p.ID, SCIMFilter{Attr: "id", Value: u.ID}, 1, 100); total != 1 || found[0].ID != u.ID {
		t.Fatalf("id filter = %+v, %d", found, total)
	}
	if found, total, _ := db.SCIMUsers(p.ID, SCIMFilter{Attr: "id", Value: "../x"}, 1, 100); total != 0 || len(found) != 0 {
		t.Fatalf("id filter on a malformed id = %+v, %d", found, total)
	}
	if _, err := db.SCIMUser(p.ID, "not-an-id"); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("a malformed id: %v", err)
	}
	if got, err := db.SCIMBySubject(p.ID, "oid-alice"); err != nil || got.ID != u.ID {
		t.Fatalf("by subject = %+v, %v", got, err)
	}
	if _, err := db.SCIMBySubject(p.ID, "nobody"); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("by an unknown subject: %v", err)
	}
	for i := 1; i < 250; i++ {
		mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: fmt.Sprintf("u%03d@acme.example", i), ExternalID: fmt.Sprintf("oid-%03d", i)}, scimNow)
	}
	seen := map[string]bool{}
	for i, want := range []int{100, 100, 50} {
		page, total, err := db.SCIMUsers(p.ID, SCIMFilter{}, 1+100*i, 100)
		if err != nil || total != 250 || len(page) != want {
			t.Fatalf("page %d = %d rows of %d, %v; want %d of 250", i+1, len(page), total, err, want)
		}
		for _, r := range page {
			if seen[r.ID] {
				t.Fatalf("page %d repeats %s", i+1, r.ID)
			}
			seen[r.ID] = true
		}
	}
	if page, total, _ := db.SCIMUsers(p.ID, SCIMFilter{}, 1, 0); len(page) != 0 || total != 250 {
		t.Fatalf("count 0 = %d rows of %d", len(page), total)
	}
}

func TestNoUsableID(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "bob@acme.example"}, scimNow)
	if u.State != SCIMStateNoID || u.Subject != "" {
		t.Fatalf("no externalId: state %q, subject %q", u.State, u.Subject)
	}
	for _, bad := range []string{strings.Repeat("x", 257), "a\nb"} {
		if v := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "x" + fmt.Sprint(len(bad)) + "@acme.example", ExternalID: bad}, scimNow); v.State != SCIMStateNoID || v.Subject != "" {
			t.Fatalf("externalId %q: state %q, subject %q", bad, v.State, v.Subject)
		}
	}
	u = updateSCIMUser(t, db, p.ID, u.ID, scimNow.Add(time.Minute), func(in *SCIMUserInput) { in.ExternalID = "oid-bob"; in.Sent |= scim.AttrExternalID })
	if u.State != SCIMStateOK || u.Subject != "oid-bob" || !u.ModifiedAt.Equal(scimNow.Add(time.Minute)) || !u.CreatedAt.Equal(scimNow) {
		t.Fatalf("after an externalId arrived: %+v", u)
	}
}

func TestATieNeverMoves(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "cat@acme.example", ExternalID: "oid-1"}, scimNow)
	u = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = "oid-2"; in.Sent |= scim.AttrExternalID })
	if u.State != SCIMStateConflict || u.Subject != "oid-1" || u.ExternalID != "oid-2" {
		t.Fatalf("another externalId: state %q, subject %q, externalId %q", u.State, u.Subject, u.ExternalID)
	}
	u = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.DisplayName = "Cat"; in.Sent |= scim.AttrDisplayName })
	if u.State != SCIMStateConflict {
		t.Fatalf("an unrelated change cleared the conflict: %+v", u)
	}
	u = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = "oid-1"; in.Sent |= scim.AttrExternalID })
	if u.State != SCIMStateOK || u.Subject != "oid-1" || u.ExternalID != "oid-1" || u.ConflictReason != "" {
		t.Fatalf("back to the first value: %+v", u)
	}
	u = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = "oid-2"; in.Sent |= scim.AttrExternalID })
	if u.State != SCIMStateConflict || u.ConflictReason != SCIMConflictMatch {
		t.Fatalf("moved away again: %+v", u)
	}
	u = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = "oid-1"; in.Sent |= scim.AttrExternalID })
	if u.State != SCIMStateOK {
		t.Fatalf("moved away and back: %+v", u)
	}
	refused := errors.New("refused")
	if _, _, err := db.SCIMUpdateUser(p.ID, u.ID, func(in *SCIMUserInput) error { in.ExternalID = "oid-3"; in.Sent |= scim.AttrExternalID; return refused },
		scimNow.Add(time.Hour), AnySCIMToken); !errors.Is(err, refused) {
		t.Fatalf("a change's error = %v", err)
	}
	if got, _ := db.SCIMUser(p.ID, u.ID); got != u {
		t.Fatalf("a refused change wrote: %+v", got)
	}
}

// An attribute a request leaves out keeps its stored value. Okta's PUT
// carries no externalId and no displayName: a change that copies such a body
// whole leaves both empty, and neither reads as a change of the match
// attribute.
func TestAnAbsentAttributeKeepsItsValue(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "dan@acme.example", ExternalID: "oid-dan", DisplayName: "Dan"}, scimNow)
	okta := SCIMUserInput{UserName: "dan@acme.example", GivenName: "Dan", FamilyName: "Doe", Email: "dan@acme.example", Active: scimTrue(),
		Sent: scim.AttrUserName | scim.AttrGivenName | scim.AttrFamilyName | scim.AttrEmail | scim.AttrActive}
	got := updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { *in = okta })
	if got.ExternalID != "oid-dan" || got.DisplayName != "Dan" || got.Subject != "oid-dan" || got.State != SCIMStateOK ||
		got.GivenName != "Dan" || got.FamilyName != "Doe" || got.Email != "dan@acme.example" || !got.Active {
		t.Fatalf("after a PUT without externalId and displayName: %+v", got)
	}
	got = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.Active, in.DisplayName = scimFalse(), "" })
	if !got.Active || got.DisplayName != "Dan" {
		t.Fatalf("an update marking nothing sent changed the row: %+v", got)
	}
	if found, total, _ := db.SCIMUsers(p.ID, SCIMFilter{Attr: "externalId", Value: "oid-dan"}, 1, 10); total != 1 || found[0].ID != u.ID {
		t.Fatalf("the provider's next query by externalId finds %d", total)
	}
	// An explicit remove of displayName clears it.
	got = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.DisplayName = ""; in.Sent |= scim.AttrDisplayName })
	if got.DisplayName != "" || got.ExternalID != "oid-dan" {
		t.Fatalf("after removing displayName: %+v", got)
	}
	// An empty externalId sent for a tied row is ignored: the row keeps its
	// value, its tie and its state.
	got = updateSCIMUser(t, db, p.ID, u.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = ""; in.Sent |= scim.AttrExternalID })
	if got.ExternalID != "oid-dan" || got.Subject != "oid-dan" || got.State != SCIMStateOK {
		t.Fatalf("after an empty externalId on a tied row: %+v", got)
	}
	// On a row with no subject an empty externalId is stored as sent.
	bare := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "eli@acme.example", ExternalID: "a\nb"}, scimNow)
	bare = updateSCIMUser(t, db, p.ID, bare.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = ""; in.Sent |= scim.AttrExternalID })
	if bare.ExternalID != "" || bare.State != SCIMStateNoID {
		t.Fatalf("an untied row after an empty externalId: %+v", bare)
	}
}

// A group update changes only what it sends: a PUT without externalId or
// members keeps both.
func TestAGroupKeepsWhatAnUpdateLeavesOut(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u1 := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "u1", ExternalID: "o1"}, scimNow)
	g, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "Sales", ExternalID: "g-sales", Members: []string{u1.ID}}, scimNow, AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	put := SCIMGroupInput{DisplayName: "Sales EMEA", Sent: scim.AttrDisplayName}
	g, _, err = db.SCIMUpdateGroup(p.ID, g.ID, func(in *SCIMGroupInput) error { *in = put; return nil }, scimNow, AnySCIMToken)
	if err != nil || g.DisplayName != "Sales EMEA" || g.ExternalID != "g-sales" || !slices.Equal(g.Members, []string{u1.ID}) {
		t.Fatalf("after a PUT without externalId and members: %+v, %v", g, err)
	}
	g, _, err = db.SCIMUpdateGroup(p.ID, g.ID, func(in *SCIMGroupInput) error {
		in.ExternalID, in.Members, in.Sent = "", nil, scim.AttrExternalID|scim.AttrMembers
		return nil
	}, scimNow, AnySCIMToken)
	if err != nil || g.ExternalID != "" || len(g.Members) != 0 || g.DisplayName != "Sales EMEA" {
		t.Fatalf("after sending externalId and members empty: %+v, %v", g, err)
	}
}

func TestUserNameModeReactivation(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	execRaw(t, db, `UPDATE login_providers SET settings = '{"scimMatch":"userName"}' WHERE id = ?`, p.ID)
	t0 := scimNow
	for _, c := range []struct {
		name  string
		after time.Duration
		want  string
	}{{"eve", 31 * 24 * time.Hour, SCIMStateConflict}, {"fay", 29 * 24 * time.Hour, SCIMStateOK}} {
		u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: c.name + "@acme.example", ExternalID: "oid-" + c.name}, t0)
		if u.Subject != c.name+"@acme.example" || u.State != SCIMStateOK {
			t.Fatalf("%s: a userName login's row: %+v", c.name, u)
		}
		u = updateSCIMUser(t, db, p.ID, u.ID, t0, func(in *SCIMUserInput) { in.Active = scimFalse(); in.Sent |= scim.AttrActive })
		if u.Active || u.InactiveSince == nil || !u.InactiveSince.Equal(t0) {
			t.Fatalf("%s: deactivated row: %+v", c.name, u)
		}
		u = updateSCIMUser(t, db, p.ID, u.ID, t0.Add(c.after), func(in *SCIMUserInput) { in.Active = scimTrue(); in.Sent |= scim.AttrActive })
		if u.State != c.want || !u.Active || u.InactiveSince != nil || u.Subject != c.name+"@acme.example" {
			t.Fatalf("%s: active again after %v: %+v; want state %q", c.name, c.after, u, c.want)
		}
		u = updateSCIMUser(t, db, p.ID, u.ID, t0.Add(c.after), func(in *SCIMUserInput) { in.DisplayName = "x"; in.Sent |= scim.AttrDisplayName })
		if u.State != c.want {
			t.Fatalf("%s: a push carrying the subject's value cleared the state to %q", c.name, u.State)
		}
	}
	// A reactivation conflict is the administrator's to resolve: renaming
	// the person away and back leaves it.
	ann := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "ann@acme.example"}, t0)
	rename := func(at time.Time, name string) SCIMUser {
		return updateSCIMUser(t, db, p.ID, ann.ID, at, func(in *SCIMUserInput) { in.UserName = name; in.Sent |= scim.AttrUserName })
	}
	updateSCIMUser(t, db, p.ID, ann.ID, t0, func(in *SCIMUserInput) { in.Active = scimFalse(); in.Sent |= scim.AttrActive })
	back := t0.Add(31 * 24 * time.Hour)
	ann = updateSCIMUser(t, db, p.ID, ann.ID, back, func(in *SCIMUserInput) { in.Active = scimTrue(); in.Sent |= scim.AttrActive })
	if ann.State != SCIMStateConflict || ann.ConflictReason != SCIMConflictReturned {
		t.Fatalf("ann active again after 31 days: %+v", ann)
	}
	if ann = rename(back, "ann2@acme.example"); ann.State != SCIMStateConflict || ann.ConflictReason != SCIMConflictReturned {
		t.Fatalf("ann renamed away: %+v", ann)
	}
	if ann = rename(back, "ann@acme.example"); ann.State != SCIMStateConflict || ann.ConflictReason != SCIMConflictReturned {
		t.Fatalf("ann renamed away and back cleared the reactivation conflict: %+v", ann)
	}
	// A tie conflict a reactivation then meets becomes the reactivation's,
	// and the subject's value coming back leaves it too.
	bo := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "bo@acme.example"}, t0)
	updateSCIMUser(t, db, p.ID, bo.ID, t0, func(in *SCIMUserInput) {
		in.UserName, in.Active, in.Sent = "bo2@acme.example", scimFalse(), scim.AttrUserName|scim.AttrActive
	})
	bo = updateSCIMUser(t, db, p.ID, bo.ID, back, func(in *SCIMUserInput) { in.Active = scimTrue(); in.Sent |= scim.AttrActive })
	if bo.State != SCIMStateConflict || bo.ConflictReason != SCIMConflictReturned {
		t.Fatalf("bo, a tie, then active again: %+v", bo)
	}
	bo = updateSCIMUser(t, db, p.ID, bo.ID, back, func(in *SCIMUserInput) { in.UserName = "bo@acme.example"; in.Sent |= scim.AttrUserName })
	if bo.State != SCIMStateConflict {
		t.Fatalf("bo's subject value came back and cleared the reactivation conflict: %+v", bo)
	}
}

func TestUniqueness(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	first := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "gus@acme.example", ExternalID: "oid-gus"}, scimNow)
	for _, in := range []SCIMUserInput{
		{UserName: "GUS@Acme.Example", ExternalID: "oid-other"},
		{UserName: "someone@acme.example", ExternalID: "oid-gus"},
	} {
		if _, _, err := db.SCIMCreateUser(p.ID, in, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMUniqueness) {
			t.Fatalf("create %+v = %v; want ErrSCIMUniqueness", in, err)
		}
	}
	if _, total, _ := db.SCIMUsers(p.ID, SCIMFilter{}, 1, 10); total != 1 {
		t.Fatalf("a refused create wrote: %d rows", total)
	}
	second := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "hal@acme.example", ExternalID: "oid-hal"}, scimNow)
	for _, change := range []func(*SCIMUserInput){
		func(in *SCIMUserInput) { in.UserName = "Gus@acme.example"; in.Sent |= scim.AttrUserName },
		func(in *SCIMUserInput) { in.ExternalID = "oid-gus"; in.Sent |= scim.AttrExternalID },
	} {
		_, _, err := db.SCIMUpdateUser(p.ID, second.ID, func(in *SCIMUserInput) error { change(in); return nil }, scimNow, AnySCIMToken)
		if !errors.Is(err, ErrSCIMUniqueness) {
			t.Fatalf("update = %v; want ErrSCIMUniqueness", err)
		}
	}
	if got, _ := db.SCIMUser(p.ID, second.ID); got != second {
		t.Fatalf("a refused update wrote: %+v", got)
	}
	// The row's own values are no collision.
	updateSCIMUser(t, db, p.ID, first.ID, scimNow, func(in *SCIMUserInput) { in.UserName = "GUS@acme.example"; in.Sent |= scim.AttrUserName })
	// Another login keeps rows of its own.
	execRaw(t, db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('other', 'okta', '', '', 0, 1)`)
	if _, _, err := db.SCIMCreateUser("other", SCIMUserInput{UserName: "gus@acme.example", ExternalID: "oid-gus"}, scimNow, AnySCIMToken); err != nil {
		t.Fatalf("the same person at another login: %v", err)
	}
	if _, err := db.SCIMUser("other", first.ID); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("another login reads this login's row: %v", err)
	}
	if _, _, err := db.SCIMCreateUser("nope", SCIMUserInput{UserName: "x"}, scimNow, AnySCIMToken); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("a create at no login: %v", err)
	}
}

func TestBounds(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	db.lowerSCIMBounds(3, 2)
	for i := range 3 {
		mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: fmt.Sprintf("u%d", i)}, scimNow)
	}
	if _, _, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: "u3"}, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMFull) {
		t.Fatalf("the fourth create = %v; want ErrSCIMFull", err)
	}
	big := make([]string, scim.MaxMembers+1)
	if _, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "huge", Members: big}, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMFull) {
		t.Fatalf("a group over scim.MaxMembers = %v; want ErrSCIMFull", err)
	}
	for i := range 2 {
		if _, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: fmt.Sprintf("g%d", i)}, scimNow, AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "g2"}, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMFull) {
		t.Fatalf("the third group = %v; want ErrSCIMFull", err)
	}
	if other := openTest(t); other.scimMaxUsers != SCIMMaxUsers || other.scimMaxGroups != SCIMMaxGroups {
		t.Fatalf("a new database's bounds = %d, %d", other.scimMaxUsers, other.scimMaxGroups)
	}
}

func TestAnAdoptionKeepsTheMatch(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := createKind(t, db, "microsoft")
	adopt := func(match string) {
		t.Helper()
		pc := oidcPending()
		pc.Settings = ProviderSettings{SCIMMatch: match}
		if err := db.SavePendingCredentials(p.ID, pc); err != nil {
			t.Fatal(err)
		}
		proven, err := db.PendingCredentials(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: proven}, scimNow); err != nil {
			t.Fatal(err)
		}
	}
	adopt(SCIMMatchUserName)
	if got, _ := db.LoginProvider(p.ID); got.Settings.SCIMMatch != SCIMMatchUserName {
		t.Fatalf("adopted match = %q", got.Settings.SCIMMatch)
	}
	if err := db.SetSCIMToken(p.ID, "h", scimNow); err != nil {
		t.Fatal(err)
	}
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "ida@acme.example", ExternalID: "oid-ida"}, scimNow)
	if u.Subject != "ida@acme.example" {
		t.Fatalf("subject under the userName match = %q", u.Subject)
	}
	adopt(SCIMMatchUserName)
	if got, _ := db.LoginProvider(p.ID); got.Settings.SCIMMatch != SCIMMatchUserName {
		t.Fatalf("a second adoption reset the match to %q", got.Settings.SCIMMatch)
	}
	// The match changes only with no token set.
	if err := db.SavePendingCredentials(p.ID, oidcPending()); !errors.Is(err, ErrSCIMMatchFixed) {
		t.Fatalf("details matching by the externalId under the token = %v, want ErrSCIMMatchFixed", err)
	}
	if err := db.RevokeSCIMToken(p.ID, scimNow); err != nil {
		t.Fatal(err)
	}
	adopt("")
	if err := db.SetSCIMToken(p.ID, "h", scimNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.Settings.SCIMMatch != "" {
		t.Fatalf("a microsoft slot's match = %q", got.Settings.SCIMMatch)
	}
	if v := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "jo@acme.example", ExternalID: "oid-jo"}, scimNow); v.Subject != "oid-jo" {
		t.Fatalf("subject under the externalId match = %q", v.Subject)
	}
}

func TestGroupsRows(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u1 := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "u1", ExternalID: "o1"}, scimNow)
	u2 := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "u2", ExternalID: "o2"}, scimNow)
	u3 := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "u3", ExternalID: "o3"}, scimNow)
	nobody := "6f1c2d3e-4b5a-4c6d-8e7f-0123456789ab"
	sorted := func(ids ...string) []string { s := slices.Clone(ids); slices.Sort(s); return s }
	g, eff, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "Sales", ExternalID: "gx", Members: []string{u1.ID, u2.ID, "nonsense", nobody, u1.ID}}, scimNow, AnySCIMToken)
	if err != nil || !scimEffectZero(eff) {
		t.Fatalf("create = %+v, %+v, %v", g, eff, err)
	}
	if !scim.ValidID(g.ID) || g.GroupID != "" || !g.CreatedAt.Equal(scimNow) || !slices.Equal(g.Members, sorted(u1.ID, u2.ID)) {
		t.Fatalf("created group = %+v", g)
	}
	if got, err := db.SCIMGroup(p.ID, g.ID, true); err != nil || !slices.Equal(got.Members, sorted(u1.ID, u2.ID)) || got.DisplayName != "Sales" {
		t.Fatalf("read back %+v, %v", got, err)
	}
	if got, _ := db.SCIMGroup(p.ID, g.ID, false); got.Members != nil {
		t.Fatalf("a read without members lists %v", got.Members)
	}
	g, eff, err = db.SCIMUpdateGroup(p.ID, g.ID, func(in *SCIMGroupInput) error {
		if !slices.Equal(in.Members, sorted(u1.ID, u2.ID)) {
			return fmt.Errorf("change saw members %v", in.Members)
		}
		in.Members = []string{u1.ID, u3.ID}
		in.Sent |= scim.AttrMembers
		return nil
	}, scimNow.Add(time.Minute), AnySCIMToken)
	if err != nil || !scimEffectZero(eff) || !slices.Equal(g.Members, sorted(u1.ID, u3.ID)) || !g.ModifiedAt.Equal(scimNow.Add(time.Minute)) {
		t.Fatalf("update = %+v, %+v, %v", g, eff, err)
	}
	if eff, err := db.SCIMDeleteUser(p.ID, u1.ID, scimNow, AnySCIMToken); err != nil || !scimEffectZero(eff) {
		t.Fatalf("delete = %+v, %v", eff, err)
	}
	if _, err := db.SCIMUser(p.ID, u1.ID); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("the deleted row reads: %v", err)
	}
	if _, err := db.SCIMDeleteUser(p.ID, u1.ID, scimNow, AnySCIMToken); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("a second delete: %v", err)
	}
	if got, _ := db.SCIMGroup(p.ID, g.ID, true); !slices.Equal(got.Members, []string{u3.ID}) {
		t.Fatalf("after the delete the group lists %v", got.Members)
	}
	if _, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "SALES"}, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMUniqueness) {
		t.Fatalf("a duplicate displayName = %v", err)
	}
	other, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "Support"}, scimNow, AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SCIMUpdateGroup(p.ID, other.ID, func(in *SCIMGroupInput) error { in.DisplayName = "sales"; in.Sent |= scim.AttrDisplayName; return nil }, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMUniqueness) {
		t.Fatalf("a rename onto a taken displayName = %v", err)
	}
	found, total, err := db.SCIMGroups(p.ID, SCIMFilter{Attr: "displayName", Value: "sAlEs"}, 1, 10, false)
	if err != nil || total != 1 || found[0].ID != g.ID || found[0].Members != nil {
		t.Fatalf("displayName filter = %+v, %d, %v", found, total, err)
	}
	if found, total, _ := db.SCIMGroups(p.ID, SCIMFilter{Attr: "externalId", Value: "gx"}, 1, 10, true); total != 1 || len(found[0].Members) != 1 {
		t.Fatalf("externalId filter = %+v, %d", found, total)
	}
	if _, total, _ := db.SCIMGroups(p.ID, SCIMFilter{}, 1, 10, false); total != 2 {
		t.Fatalf("groups = %d", total)
	}
	if eff, err := db.SCIMDeleteGroup(p.ID, g.ID, scimNow, AnySCIMToken); err != nil || !scimEffectZero(eff) {
		t.Fatalf("group delete = %+v, %v", eff, err)
	}
	var left int
	if err := db.r.QueryRow(`SELECT count(*) FROM scim_group_members WHERE provider_id = ?`, p.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("members left after the group's delete: %d, %v", left, err)
	}
	if _, err := db.SCIMGroup(p.ID, g.ID, false); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("the deleted group reads: %v", err)
	}
}

func TestSCIMPeople(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "amy", ExternalID: "o-amy"}, scimNow)
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "ben"}, scimNow)
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "cy", ExternalID: "o-cy", Active: scimFalse()}, scimNow)
	d := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "dee", ExternalID: "o-dee"}, scimNow)
	updateSCIMUser(t, db, p.ID, d.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = "o-dee-2"; in.Sent |= scim.AttrExternalID })
	// Two people two conditions hold of: an inactive one in conflict, and
	// an inactive one with no usable id.
	e := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "eve", ExternalID: "o-eve"}, scimNow)
	updateSCIMUser(t, db, p.ID, e.ID, scimNow, func(in *SCIMUserInput) { in.ExternalID = "o-eve-2"; in.Sent |= scim.AttrExternalID })
	updateSCIMUser(t, db, p.ID, e.ID, scimNow, func(in *SCIMUserInput) { in.Active = scimFalse(); in.Sent |= scim.AttrActive })
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "fay", Active: scimFalse()}, scimNow)
	names := func(us []SCIMUser) (out []string) {
		for _, u := range us {
			out = append(out, u.UserName)
		}
		return out
	}
	for state, want := range map[string][]string{"": {"amy", "ben", "cy", "dee", "eve", "fay"}, "member": {"amy"},
		"no-id": {"ben"}, "inactive": {"cy", "fay"}, "conflict": {"dee", "eve"}} {
		got, next, err := db.SCIMPeople(p.ID, state, "", 10)
		if err != nil || !slices.Equal(names(got), want) || next != "" {
			t.Errorf("people %q = %v, %q, %v; want %v", state, names(got), next, err, want)
		}
		for _, u := range got {
			if state != "" && SCIMListState(u) != state {
				t.Errorf("%s is listed under %q and is in %q", u.UserName, state, SCIMListState(u))
			}
		}
	}
	first, next, err := db.SCIMPeople(p.ID, "", "", 3)
	if err != nil || !slices.Equal(names(first), []string{"amy", "ben", "cy"}) || next == "" {
		t.Fatalf("first page = %v, %q, %v", names(first), next, err)
	}
	if rest, next, err := db.SCIMPeople(p.ID, "", next, 3); err != nil || !slices.Equal(names(rest), []string{"dee", "eve", "fay"}) || next != "" {
		t.Fatalf("second page = %v, %q, %v", names(rest), next, err)
	}
	if _, _, err := db.SCIMPeople(p.ID, "gone", "", 3); err == nil {
		t.Fatal("an unknown state is read")
	}
}

// tableRows is every row of table, each rendered whole, in key order.
func tableRows(t *testing.T, db *DB, table string) []string {
	t.Helper()
	rows, err := db.r.Query(`SELECT * FROM ` + table + ` ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%q", fmt.Sprint(vals...)))
	}
	return out
}

func TestConnectingWritesOnlyRows(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	if _, err := db.SetProviderEnabled(p.ID, true, limitedIf(true), scimNow); err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "kim")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "oid-kim", Username: "kim"}, true, limitedIf(true), scimNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintProviderSignInAs(ProviderSignIn{Username: "kim", ProviderID: p.ID, Subject: "oid-kim",
		Label: "Kim's iPhone", Platform: "ios", Limited: limitedIf(true)}, scimNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "oid-kim", Username: "kim",
		Label: "Web browser", Keep: true, Limited: limitedIf(true)}, scimNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateGroup("Sales", "root", scimNow); err != nil {
		t.Fatal(err)
	}
	snapshot := func() map[string][]string {
		out := map[string][]string{}
		for _, table := range []string{"tokens", "users", "groups", "group_members", "user_identities"} {
			out[table] = tableRows(t, db, table)
		}
		return out
	}
	before := snapshot()
	if len(before["tokens"]) != 2 {
		t.Fatalf("kim holds %d sign-ins", len(before["tokens"]))
	}
	check := func(what string, eff SCIMEffect, err error) {
		t.Helper()
		if err != nil || !scimEffectZero(eff) {
			t.Fatalf("%s while connecting = %+v, %v", what, eff, err)
		}
	}
	kim, eff, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: "kim@acme.example", ExternalID: "oid-kim", DisplayName: "Kim"}, scimNow, AnySCIMToken)
	check("create", eff, err)
	if kim.Username != "kim" {
		t.Fatalf("the row's bound account = %q", kim.Username)
	}
	newcomer, eff, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: "lee@acme.example", ExternalID: "oid-lee"}, scimNow, AnySCIMToken)
	check("create of an unbound person", eff, err)
	g, eff, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "Sales", Members: []string{kim.ID, newcomer.ID}}, scimNow, AnySCIMToken)
	check("group create", eff, err)
	_, eff, err = db.SCIMUpdateUser(p.ID, kim.ID, func(in *SCIMUserInput) error { in.Active = scimFalse(); in.Sent |= scim.AttrActive; return nil }, scimNow, AnySCIMToken)
	check("deactivation", eff, err)
	_, eff, err = db.SCIMUpdateUser(p.ID, kim.ID, func(in *SCIMUserInput) error { in.ExternalID = "oid-kim-2"; in.Sent |= scim.AttrExternalID; return nil }, scimNow, AnySCIMToken)
	check("a new match value", eff, err)
	_, eff, err = db.SCIMUpdateGroup(p.ID, g.ID, func(in *SCIMGroupInput) error {
		in.DisplayName = "Sales EMEA"
		in.Sent |= scim.AttrDisplayName
		in.Members = nil
		in.Sent |= scim.AttrMembers
		return nil
	}, scimNow, AnySCIMToken)
	check("group update", eff, err)
	eff, err = db.SCIMDeleteGroup(p.ID, g.ID, scimNow, AnySCIMToken)
	check("group delete", eff, err)
	eff, err = db.SCIMDeleteUser(p.ID, kim.ID, scimNow, AnySCIMToken)
	check("delete", eff, err)
	after := snapshot()
	for table, rows := range before {
		if !slices.Equal(rows, after[table]) {
			t.Errorf("%s changed while connecting:\n before %v\n after  %v", table, rows, after[table])
		}
	}
}

func TestClearingTheCredentialsRevokesTheToken(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	if _, err := db.ClearProviderCredentials(p.ID, scimNow); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil || got.DirectoryState != "" || got.SCIMTokenAt != nil {
		t.Fatalf("after clearing: state %q, token at %v, %v", got.DirectoryState, got.SCIMTokenAt, err)
	}
	if _, _, err := db.SCIMTokenHolder(); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("holder after clearing: %v", err)
	}
}

// A write given the hash of the token its request carried commits only while
// the login still holds exactly that hash: after a rotation or a revoke it
// is ErrNoSCIMToken and writes nothing.
func TestAWriteCommitsOnlyUnderTheHeldToken(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "ann@example.com", ExternalID: "ext-ann", Active: scimTrue()}, scimNow)
	off := func(in *SCIMUserInput) error { in.Active = scimFalse(); in.Sent |= scim.AttrActive; return nil }

	if _, _, err := db.SCIMUpdateUser(p.ID, u.ID, off, scimNow, HeldToken("hash-old")); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("update under another hash = %v, want ErrNoSCIMToken", err)
	}
	if _, _, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: "bob@example.com", ExternalID: "ext-bob"}, scimNow, SCIMHeld{}); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("create under no hash = %v, want ErrNoSCIMToken", err)
	}
	if err := db.RevokeSCIMToken(p.ID, scimNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SCIMDeleteUser(p.ID, u.ID, scimNow, HeldToken("hash-1")); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("delete after a revoke = %v, want ErrNoSCIMToken", err)
	}
	got, err := db.SCIMUser(p.ID, u.ID)
	if err != nil || !got.Active {
		t.Fatalf("ann after the refused writes: %+v, %v", got, err)
	}
	if _, total, _ := db.SCIMUsers(p.ID, SCIMFilter{}, 1, 0); total != 1 {
		t.Fatalf("%d users, want 1", total)
	}

	if err := db.SetSCIMToken(p.ID, "hash-2", scimNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SCIMUpdateUser(p.ID, u.ID, off, scimNow, HeldToken("hash-2")); err != nil {
		t.Fatalf("update under the held hash = %v", err)
	}
}

// Every SCIM write names the token it is made under: a write naming no token
// (the zero SCIMHeld) is refused like one naming a token the login no longer
// holds, so a caller that forgets the token's hash commits nothing.
func TestAWriteNamingNoTokenIsRefused(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := createKind(t, db, "microsoft")
	if err := db.SetSCIMToken(p.ID, "hash-1", loginNow); err != nil {
		t.Fatal(err)
	}
	in := SCIMUserInput{UserName: "ann@acme.example", ExternalID: "s-ann"}
	for name, held := range map[string]SCIMHeld{"no token": {}, "another token": HeldToken("hash-2"), "an empty hash": HeldToken("")} {
		if _, _, err := db.SCIMCreateUser(p.ID, in, loginNow, held); !errors.Is(err, ErrNoSCIMToken) {
			t.Fatalf("a create naming %s = %v", name, err)
		}
	}
	u, _, err := db.SCIMCreateUser(p.ID, in, loginNow, HeldToken("hash-1"))
	if err != nil {
		t.Fatalf("a create under the token held = %v", err)
	}
	if _, err := db.SCIMDeleteUser(p.ID, u.ID, loginNow, SCIMHeld{}); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("a delete naming no token = %v", err)
	}
}

// A bad externalId held back from a push (BadExternalID) refuses the write,
// writing nothing, only where the externalId is what the login matches people
// by; a login matching by the userName writes the rest of the push and keeps
// the stored externalId.
func TestABadExternalIDRefusesOnlyWhereItIsTheMatch(t *testing.T) {
	t.Parallel()
	bad := &scim.Error{Status: 400, Type: "invalidValue", Detail: "externalId holds a control or format character"}
	for _, match := range []string{SCIMMatchExternalID, SCIMMatchUserName} {
		db := openTest(t)
		p := scimFixture(t, db)
		execRaw(t, db, `UPDATE login_providers SET settings = json_object('scimMatch', ?) WHERE id = ?`, match, p.ID)
		refuses := match == SCIMMatchExternalID

		_, _, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: "kim@acme.example", BadExternalID: bad}, scimNow, AnySCIMToken)
		var se *scim.Error
		if refuses != errors.As(err, &se) || (!refuses && err != nil) {
			t.Fatalf("%s: a create with a bad externalId = %v", match, err)
		}
		if _, total, _ := db.SCIMUsers(p.ID, SCIMFilter{}, 1, 10); total != map[bool]int{true: 0, false: 1}[refuses] {
			t.Fatalf("%s: after the create the login holds %d people", match, total)
		}

		ann := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "ann@acme.example", ExternalID: "oid-ann"}, scimNow)
		got, _, err := db.SCIMUpdateUser(p.ID, ann.ID, func(in *SCIMUserInput) error {
			in.DisplayName, in.Active, in.Sent = "Ann", scimFalse(), scim.AttrDisplayName|scim.AttrActive
			in.BadExternalID = bad
			return nil
		}, scimNow, AnySCIMToken)
		if refuses != errors.As(err, &se) || (!refuses && err != nil) {
			t.Fatalf("%s: an update with a bad externalId = %v", match, err)
		}
		stored, err := db.SCIMUser(p.ID, ann.ID)
		if err != nil {
			t.Fatal(err)
		}
		if refuses && (stored.DisplayName != "" || !stored.Active) {
			t.Fatalf("%s: the refused update wrote %+v", match, stored)
		}
		if !refuses && (got.DisplayName != "Ann" || got.Active || got.ExternalID != "oid-ann") {
			t.Fatalf("%s: the update = %+v; want the rest written and the externalId kept", match, got)
		}
	}
}

// Every spelling of one name in any case folds to one key: Σ, σ and ς are one
// letter, so under the userName match two pushes of Σίσυφος, σίσυφος or
// ςίσυφος cannot be two people, a filter finds the one row by any of them,
// and the same holds for a group's displayName.
func TestTheSigmasFoldToOneName(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	execRaw(t, db, `UPDATE login_providers SET settings = '{"scimMatch":"userName"}' WHERE id = ?`, p.ID)
	u := mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "σίσυφος"}, scimNow)
	for _, name := range []string{"Σίσυφος", "ςίσυφος", "ΣΊΣΥΦΟΣ", "σίσυφοσ"} {
		if _, _, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: name}, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMUniqueness) {
			t.Fatalf("a create of %s beside σίσυφος = %v, want ErrSCIMUniqueness", name, err)
		}
		found, total, err := db.SCIMUsers(p.ID, SCIMFilter{Attr: "userName", Value: name}, 1, 10)
		if err != nil || total != 1 || found[0].ID != u.ID {
			t.Fatalf("userName eq %s = %+v (%d), %v", name, found, total, err)
		}
	}
	if _, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "Σίσυφος"}, scimNow, AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SCIMCreateGroup(p.ID, SCIMGroupInput{DisplayName: "ςίσυφος"}, scimNow, AnySCIMToken); !errors.Is(err, ErrSCIMUniqueness) {
		t.Fatalf("a group ςίσυφος beside Σίσυφος = %v, want ErrSCIMUniqueness", err)
	}
	for _, c := range [][2]string{{"Kelvin", "kelvin"}, {"\u212Aelvin", "kelvin"}, {"STRA\u1E9EE", "straße"}, {"e\u0301", "É"}, {"ϑ", "Θ"}} {
		if scimFold(c[0]) != scimFold(c[1]) {
			t.Fatalf("%q and %q fold to %q and %q", c[0], c[1], scimFold(c[0]), scimFold(c[1]))
		}
	}
}

// The fold is Unicode's simple case folding, as identity providers compare
// names: a letter that folds to several (ß to ss, the ligature ﬁ to fi, İ to
// i with a dot) keeps its own key, so straße and strasse are two people.
func TestTheFoldNeverMergesOneLetterWithSeveral(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := scimFixture(t, db)
	execRaw(t, db, `UPDATE login_providers SET settings = '{"scimMatch":"userName"}' WHERE id = ?`, p.ID)
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "straße"}, scimNow)
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "strasse"}, scimNow)
	for _, c := range [][2]string{{"ß", "ss"}, {"\uFB01", "fi"}, {"\u0130", "i\u0307"}, {"\u0149", "\u02BCn"}} {
		if scimFold(c[0]) == scimFold(c[1]) {
			t.Fatalf("%q and %q fold to one key %q", c[0], c[1], scimFold(c[0]))
		}
	}
}
