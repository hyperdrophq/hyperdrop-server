package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/scim"
)

// actFixture is a verified microsoft login, on, its directory connecting
// and its match step done, with boss, an administrator bound at s-admin who
// holds a password device token and a device token the login signed in. Its
// clock is the wall clock, since SCIMPreview reads which sign-ins are live
// at the time of the call.
type actFixture struct {
	db                         *DB
	p                          LoginProvider
	now                        time.Time
	bossPassword, bossProvider string
}

func newActFixture(t *testing.T) actFixture {
	t.Helper()
	db := openTest(t)
	f := actFixture{db: db, p: createKind(t, db, "microsoft"), now: time.Now().UTC().Truncate(time.Second)}
	readyProvider(t, db, f.p.ID)
	if err := db.SetSCIMToken(f.p.ID, "hash-1", f.now); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderMatchDone(f.p.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("boss", "pw-boss", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	f.bind(t, "boss", "s-admin", "Boss")
	var err error
	if f.bossPassword, err = db.MintTokenCreatedAt("boss", "Boss's Mac", f.now); err != nil {
		t.Fatal(err)
	}
	if _, f.bossProvider, err = db.MintProviderSignInAs(ProviderSignIn{Username: "boss", ProviderID: f.p.ID, Subject: "s-admin",
		Label: "Boss's iPhone", Platform: "ios", Limited: limitedIf(true)}, f.now); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f actFixture) bind(t *testing.T, name, subject, display string) {
	t.Helper()
	if err := f.db.BindIdentity(Identity{ProviderID: f.p.ID, Subject: subject, Username: name, DisplayName: display}, true, limitedIf(true), f.now); err != nil {
		t.Fatal(err)
	}
}

// member makes name an account bound at subject, signed in through the
// login on a phone and in a kept browser, both limited, and answers the
// phone's raw token.
func (f actFixture) member(t *testing.T, name, subject, display string) string {
	t.Helper()
	mustUser(t, f.db, name)
	f.bind(t, name, subject, display)
	_, phone, err := f.db.MintProviderSignInAs(ProviderSignIn{Username: name, ProviderID: f.p.ID, Subject: subject,
		Label: "Phone", Platform: "ios", Limited: limitedIf(true)}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: f.p.ID, Subject: subject, Username: name,
		Label: "Web browser", Keep: true, Limited: limitedIf(true)}, f.now); err != nil {
		t.Fatal(err)
	}
	return phone
}

// linkedPhone adds name a phone through the device link of its sign-in raw.
func (f actFixture) linkedPhone(t *testing.T, name, raw string) string {
	t.Helper()
	approver := tokenNamedIn(t, mustUserRow(t, f.db, name), TokenHash(raw)).ID
	_, secret, err := f.db.MintDeviceLink(name, approver, "mark", false, f.now)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := f.db.ClaimDeviceLink(secret, "Pixel 9", "android", "mark", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.ApproveDeviceLink(name, approver, claim.LinkID, claim.Number, f.now); err != nil {
		t.Fatal(err)
	}
	_, linked, _, err := f.db.SpendDeviceLink(claim.ClaimID, claim.PollSecret, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return linked
}

// push stores a person the directory pushes, active.
func (f actFixture) push(t *testing.T, userName, externalID, display string) SCIMUser {
	t.Helper()
	u, _, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: userName, ExternalID: externalID, DisplayName: display,
		Email: userName}, f.now, AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMCreateUser(%s) = %v", userName, err)
	}
	return u
}

func (f actFixture) pushGroup(t *testing.T, name string, members ...string) (SCIMGroup, SCIMEffect) {
	t.Helper()
	g, eff, err := f.db.SCIMCreateGroup(f.p.ID, SCIMGroupInput{DisplayName: name, Members: members}, f.now, AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMCreateGroup(%s) = %v", name, err)
	}
	return g, eff
}

// activate passes the directory's match step and activates it.
func (f actFixture) activate(t *testing.T, signOut int) SCIMActivation {
	t.Helper()
	if err := f.db.SetSCIMMatchDone(f.p.ID); err != nil {
		t.Fatalf("SetSCIMMatchDone = %v", err)
	}
	a, err := f.db.ActivateSCIM(f.p.ID, "boss", signOut, f.now)
	if err != nil {
		t.Fatalf("ActivateSCIM = %v", err)
	}
	return a
}

// setActive sends the person id's active attribute alone.
func (f actFixture) setActive(t *testing.T, id string, active bool, at time.Time) SCIMEffect {
	t.Helper()
	_, eff, err := f.db.SCIMUpdateUser(f.p.ID, id, func(in *SCIMUserInput) error {
		in.Active = &active
		in.Sent = scim.AttrActive
		return nil
	}, at, AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMUpdateUser(active %v) = %v", active, err)
	}
	return eff
}

// setExternalID sends the person id's externalId alone.
func (f actFixture) setExternalID(t *testing.T, id, value string) (SCIMUser, SCIMEffect) {
	t.Helper()
	u, eff, err := f.db.SCIMUpdateUser(f.p.ID, id, func(in *SCIMUserInput) error {
		in.ExternalID = value
		in.Sent = scim.AttrExternalID
		return nil
	}, f.now, AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMUpdateUser(externalId %q) = %v", value, err)
	}
	return u, eff
}

func (f actFixture) tokens(t *testing.T, name string) int {
	t.Helper()
	return len(mustUserRow(t, f.db, name).Tokens)
}

func (f actFixture) holds(t *testing.T, name, hash string) bool {
	t.Helper()
	for _, tok := range mustUserRow(t, f.db, name).Tokens {
		if tok.SHA256 == hash {
			return true
		}
	}
	return false
}

func (f actFixture) members(t *testing.T, groupID string) []string {
	t.Helper()
	_, people, err := f.db.GroupMembersPage(groupID, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, p := range people {
		out = append(out, p.Username)
	}
	return out
}

func (f actFixture) identity(t *testing.T, subject string) Identity {
	t.Helper()
	id, err := f.db.IdentityBySubject(f.p.ID, subject)
	if err != nil {
		t.Fatalf("IdentityBySubject(%s) = %v", subject, err)
	}
	return id
}

// snapshot is every row of the tables activation writes.
func (f actFixture) snapshot(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, table := range []string{"tokens", "users", "groups", "group_members", "user_identities", "login_providers"} {
		out[table] = tableRows(t, f.db, table)
	}
	return out
}

func sameSnapshot(t *testing.T, what string, before, after map[string][]string) {
	t.Helper()
	for table, rows := range before {
		if !slices.Equal(rows, after[table]) {
			t.Errorf("%s changed %s:\n before %v\n after  %v", what, table, rows, after[table])
		}
	}
}

func TestActivateInOrder(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	staff, err := f.db.CreateGroup("Staff", "boss", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderDefaultGroups(f.p.ID, []string{staff.ID}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderAdmission(f.p.ID, true, 5<<30); err != nil {
		t.Fatal(err)
	}
	annPhone := f.member(t, "ann", "s-ann", "Ann")
	f.member(t, "gone", "s-gone", "Gone")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	newcomer := f.push(t, "new@acme.example", "s-new", "New Person")
	g, _ := f.pushGroup(t, "Sales", ann.ID, newcomer.ID)

	pv, err := f.db.SCIMPreview(f.p.ID, "boss")
	if err != nil {
		t.Fatal(err)
	}
	want := SCIMPreview{Pushed: 3, Usable: 3, Matched: 2, ToMake: 1, SignOut: 1, SignOutNames: []string{"Gone"}, AdminPushed: true}
	if !reflect.DeepEqual(pv, want) {
		t.Fatalf("SCIMPreview = %+v, want %+v", pv, want)
	}

	a := f.activate(t, 1)
	if a.SignedOut != 1 || a.Made != 1 || a.Groups != 1 {
		t.Fatalf("ActivateSCIM = %+v, want 1 signed out, 1 made, 1 group", a)
	}
	if !slices.Equal(a.SignedOutNames, []string{"gone"}) || !slices.Equal(a.MadeNames, []string{"new-person"}) {
		t.Fatalf("names: signed out %q, made %q", a.SignedOutNames, a.MadeNames)
	}
	if n := f.tokens(t, "gone"); n != 0 {
		t.Fatalf("gone holds %d sign-ins after the activation", n)
	}
	if id := f.identity(t, "s-gone"); id.LastCheck != "not_in_tenant" {
		t.Fatalf("gone's last check = %q", id.LastCheck)
	}
	made := mustUserRow(t, f.db, "new-person")
	if made.Role != RoleUser || made.PasswordHash != ProviderPasswordMarker || made.QuotaBytes != 5<<30 || len(made.Tokens) != 0 {
		t.Fatalf("the made account: role %q, password %q, quota %d, %d sign-ins", made.Role, made.PasswordHash, made.QuotaBytes, len(made.Tokens))
	}
	if id := f.identity(t, "s-new"); id.Username != "new-person" || id.LastCheck != "member" || id.DisplayName != "New Person" ||
		id.Email != "new@acme.example" {
		t.Fatalf("the made account's identity = %+v", id)
	}
	if got := f.members(t, staff.ID); !slices.Contains(got, "new-person") {
		t.Fatalf("the made account is not in the login's default group: %q", got)
	}
	if len(a.GroupChanges) != 1 || !a.GroupChanges[0].Created || a.GroupChanges[0].Name != "Sales" ||
		!slices.Equal(a.GroupChanges[0].Added, []string{"ann", "new-person"}) {
		t.Fatalf("group changes = %+v", a.GroupChanges)
	}
	hg := mustGroupRow(t, f.db, a.GroupChanges[0].GroupID)
	if hg.ProviderID != f.p.ID || hg.ExternalID != SCIMGroupPrefix+g.ID || hg.ExternalLabel != "Sales" || !IsSCIMGroup(hg) {
		t.Fatalf("the HyperDrop group = %+v", hg)
	}
	if got := f.members(t, hg.ID); !slices.Equal(got, []string{"ann", "new-person"}) {
		t.Fatalf("the HyperDrop group's members = %q", got)
	}
	if sg, _ := f.db.SCIMGroup(f.p.ID, g.ID, false); sg.GroupID != hg.ID {
		t.Fatalf("the pushed group names %q, want %q", sg.GroupID, hg.ID)
	}
	wantRenewAt(t, "ann's phone", tokenNamedIn(t, mustUserRow(t, f.db, "ann"), TokenHash(annPhone)), nil)
	p, err := f.db.LoginProvider(f.p.ID)
	if err != nil || p.AutoCreate || p.DirectoryState != DirectoryActive {
		t.Fatalf("the login: autoCreate %v, state %q, %v", p.AutoCreate, p.DirectoryState, err)
	}
	if !f.holds(t, "boss", TokenHash(f.bossPassword)) || !f.holds(t, "boss", TokenHash(f.bossProvider)) {
		t.Fatal("the pushed administrator lost a sign-in")
	}
	// Activating an active directory writes nothing.
	before := f.snapshot(t)
	if a, err := f.db.ActivateSCIM(f.p.ID, "boss", 0, f.now.Add(time.Hour)); err != nil || a.SignedOut != 0 || a.Made != 0 || a.Groups != 0 {
		t.Fatalf("a second activation = %+v, %v", a, err)
	}
	sameSnapshot(t, "a second activation", before, f.snapshot(t))
}

func TestActivationRefusals(t *testing.T) {
	t.Parallel()
	// unmatched is a fixture whose directory's match step is owed: boss
	// pushed, gone bound and signed in with no row. ready is one activation
	// would take, the step passed.
	unmatched := func(t *testing.T) (actFixture, SCIMUser) {
		f := newActFixture(t)
		f.member(t, "gone", "s-gone", "Gone")
		return f, f.push(t, "boss@acme.example", "s-admin", "Boss")
	}
	ready := func(t *testing.T) (actFixture, SCIMUser) {
		f, boss := unmatched(t)
		if err := f.db.SetSCIMMatchDone(f.p.ID); err != nil {
			t.Fatal(err)
		}
		return f, boss
	}
	refused := func(t *testing.T, f actFixture, signOut int, check func(error) bool) {
		t.Helper()
		before := f.snapshot(t)
		_, err := f.db.ActivateSCIM(f.p.ID, "boss", signOut, f.now)
		if !check(err) {
			t.Fatalf("ActivateSCIM = %v", err)
		}
		sameSnapshot(t, "a refused activation", before, f.snapshot(t))
	}
	notReady := func(reason string) func(error) bool {
		return func(err error) bool {
			var nr *SCIMNotReady
			return errors.As(err, &nr) && nr.Reason == reason
		}
	}

	f, _ := ready(t)
	execRaw(t, f.db, `UPDATE login_providers SET verified_at = NULL WHERE id = ?`, f.p.ID)
	refused(t, f, 1, notReady("test-first"))

	f = newActFixture(t)
	refused(t, f, 0, notReady("mapping"))

	f, admin := ready(t)
	f.setActive(t, admin.ID, false, f.now)
	refused(t, f, 1, notReady("mapping"))

	f, admin = ready(t)
	if u, _ := f.setExternalID(t, admin.ID, "s-admin-2"); u.State != SCIMStateConflict {
		t.Fatalf("the administrator's row = %q", u.State)
	}
	refused(t, f, 1, notReady("mapping"))

	f, _ = unmatched(t)
	refused(t, f, 1, notReady("match-first"))

	f, _ = ready(t)
	refused(t, f, 0, func(err error) bool {
		var changed *SCIMSignOutChanged
		return errors.As(err, &changed) && changed.Now == 1
	})

	f, _ = ready(t)
	if err := f.db.RevokeSCIMToken(f.p.ID, f.now); err != nil {
		t.Fatal(err)
	}
	refused(t, f, 1, func(err error) bool { return errors.Is(err, ErrNoSCIMToken) })
}

func TestAPasswordSignInSurvivesActivation(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	// root: an administrator bound nowhere.
	if _, _, err := f.db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.MintTokenCreatedAt("root", "Root's Mac", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.MintWebSession("root", "Kept", true, f.now); err != nil {
		t.Fatal(err)
	}
	// chief: an administrator bound at the login with no row, holding a
	// password sign-in, one the login made and a phone that one added.
	if _, _, err := f.db.CreateUser("chief", "pw-chief", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	f.bind(t, "chief", "s-chief", "Chief")
	chiefPassword, err := f.db.MintTokenCreatedAt("chief", "Chief's Mac", f.now)
	if err != nil {
		t.Fatal(err)
	}
	_, chiefProvider, err := f.db.MintProviderSignInAs(ProviderSignIn{Username: "chief", ProviderID: f.p.ID, Subject: "s-chief",
		Label: "Chief's iPhone", Platform: "ios"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	chiefLinked := f.linkedPhone(t, "chief", chiefProvider)

	pv, err := f.db.SCIMPreview(f.p.ID, "boss")
	if err != nil || pv.SignOut != 1 || !slices.Equal(pv.SignOutNames, []string{"Chief"}) {
		t.Fatalf("SCIMPreview = %+v, %v", pv, err)
	}
	a := f.activate(t, 1)
	if !slices.Equal(a.SignedOutNames, []string{"chief"}) {
		t.Fatalf("signed out %q", a.SignedOutNames)
	}
	if !f.holds(t, "chief", TokenHash(chiefPassword)) || f.holds(t, "chief", TokenHash(chiefProvider)) ||
		f.holds(t, "chief", TokenHash(chiefLinked)) || f.tokens(t, "chief") != 1 {
		t.Fatalf("chief's sign-ins after the activation: %q", methods(t, f.db, "chief"))
	}
	if _, err := f.db.Authenticate("chief", "pw-chief"); err != nil {
		t.Fatalf("chief's password: %v", err)
	}
	if !f.holds(t, "boss", TokenHash(f.bossPassword)) || !f.holds(t, "boss", TokenHash(f.bossProvider)) {
		t.Fatal("the pushed administrator lost a sign-in")
	}
	if n := f.tokens(t, "root"); n != 2 {
		t.Fatalf("root holds %d sign-ins, want its 2", n)
	}
}

func TestADeactivationSignsOutInTheSameWrite(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.linkedPhone(t, "ann", f.annPhoneRaw(t))
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	share := mustShare(t, f.db, CreateOptions{Name: "plans", Owner: "ann"})
	f.pushGroup(t, "Sales", ann.ID)
	a := f.activate(t, 0)
	gid := a.GroupChanges[0].GroupID

	eff := f.setActive(t, ann.ID, false, f.now.Add(time.Minute))
	if !eff.Ended || eff.Account != "ann" || eff.Returned || eff.Made != "" {
		t.Fatalf("the deactivation's effect = %+v", eff)
	}
	if n := f.tokens(t, "ann"); n != 0 {
		t.Fatalf("ann holds %d sign-ins after the deactivation", n)
	}
	if _, err := f.db.Share(share.ID); err != nil {
		t.Fatalf("ann's share after the deactivation: %v", err)
	}
	if got := f.members(t, gid); len(got) != 0 {
		t.Fatalf("the pushed group after the deactivation = %q", got)
	}
	if len(eff.Groups) != 1 || eff.Groups[0].GroupID != gid || !slices.Equal(eff.Groups[0].Removed, []string{"ann"}) {
		t.Fatalf("the deactivation's group changes = %+v", eff.Groups)
	}
	if id := f.identity(t, "s-ann"); id.Username != "ann" || id.LastCheck != "deactivated" {
		t.Fatalf("ann's identity = %+v", id)
	}

	eff = f.setActive(t, ann.ID, true, f.now.Add(2*time.Minute))
	if !eff.Returned || eff.Account != "ann" || eff.Ended || eff.Made != "" {
		t.Fatalf("the return's effect = %+v", eff)
	}
	if n := f.tokens(t, "ann"); n != 0 {
		t.Fatalf("ann holds %d sign-ins after the return", n)
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{"ann"}) {
		t.Fatalf("the pushed group after the return = %q", got)
	}
	if len(eff.Groups) != 1 || !slices.Equal(eff.Groups[0].Added, []string{"ann"}) {
		t.Fatalf("the return's group changes = %+v", eff.Groups)
	}
	if id := f.identity(t, "s-ann"); id.LastCheck != "member" {
		t.Fatalf("ann's last check after the return = %q", id.LastCheck)
	}
}

// annPhoneRaw mints ann a further phone through the login and answers it.
func (f actFixture) annPhoneRaw(t *testing.T) string {
	t.Helper()
	_, raw, err := f.db.MintProviderSignInAs(ProviderSignIn{Username: "ann", ProviderID: f.p.ID, Subject: "s-ann",
		Label: "Second phone", Platform: "ios"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestADeactivatedAdministratorKeepsThePassword(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	bossLinked := f.linkedPhone(t, "boss", f.bossProvider)
	enrolAt(t, f.db, "boss", f.now)
	enrolled := mustUserRow(t, f.db, "boss")
	admin := f.push(t, "boss@acme.example", "s-admin", "Boss")
	f.activate(t, 0)

	eff := f.setActive(t, admin.ID, false, f.now.Add(time.Minute))
	if !eff.Ended || eff.Account != "boss" {
		t.Fatalf("the administrator's deactivation = %+v", eff)
	}
	if !f.holds(t, "boss", TokenHash(f.bossPassword)) || f.holds(t, "boss", TokenHash(f.bossProvider)) ||
		f.holds(t, "boss", TokenHash(bossLinked)) || f.tokens(t, "boss") != 1 {
		t.Fatalf("boss's sign-ins after the deactivation: %q", methods(t, f.db, "boss"))
	}
	u, err := f.db.Authenticate("boss", "pw-boss")
	if err != nil || u.Role != RoleAdmin {
		t.Fatalf("boss's password after the deactivation: %+v, %v", u.Role, err)
	}
	if after := mustUserRow(t, f.db, "boss"); !after.TwoFactorEnabled() || after.TOTPStored != enrolled.TOTPStored ||
		!after.TOTPConfirmedAt.Equal(*enrolled.TOTPConfirmedAt) {
		t.Fatalf("boss's second factor after the deactivation: %v", after.TwoFactorEnabled())
	}
}

// A leaver answer ends the sign-ins the login made, as Task 1's limits
// count them: of an administrator, a phone added through a device link
// from a sign-in the login made, and never a password sign-in.
func TestALeaverAnswerEndsWhatTheLoginLimits(t *testing.T) {
	t.Parallel()
	s := newDirectorySignIns(t)
	if got, err := s.db.SignedInSubjects(s.p.ID); err != nil || !got["B1"] || !got["M1"] {
		t.Fatalf("SignedInSubjects = %v, %v", got, err)
	}
	ended, err := s.db.RecordCheckEnded(s.p.ID, "B1", "deactivated", true, s.t0.Add(time.Hour))
	if err != nil || !ended {
		t.Fatalf("the administrator's leaver answer = %v, %v", ended, err)
	}
	boss := mustUserRow(t, s.db, "boss")
	if len(boss.Tokens) != 1 || boss.Tokens[0].SHA256 != TokenHash(s.bossPassword) {
		t.Fatalf("boss's sign-ins after the answer: %q", methods(t, s.db, "boss"))
	}
}

func TestAPasswordAccountIsNeverMatched(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	mustUser(t, f.db, "ann")
	annToken, err := f.db.MintTokenCreatedAt("ann", "Ann's Mac", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.activate(t, 0)
	_, eff, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "ann@acme.example", ExternalID: "s-ann",
		DisplayName: "Ann", Email: "ann@acme.example"}, f.now, AnySCIMToken)
	if err != nil || eff.Made != "ann-2" || eff.Account != "ann-2" {
		t.Fatalf("the create = %+v, %v", eff, err)
	}
	if ids, err := f.db.AccountIdentities("ann"); err != nil || len(ids["ann"]) != 0 {
		t.Fatalf("ann's identities = %v, %v", ids, err)
	}
	if _, err := f.db.Authenticate("ann", "pw"); err != nil {
		t.Fatalf("ann's password: %v", err)
	}
	if !f.holds(t, "ann", TokenHash(annToken)) || f.tokens(t, "ann") != 1 {
		t.Fatal("ann's sign-in changed")
	}
}

func TestADeleteForgetsTheRowNotTheBinding(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	f.activate(t, 0)
	users := countRows(t, f.db, `SELECT count(*) FROM users`)

	eff, err := f.db.SCIMDeleteUser(f.p.ID, ann.ID, f.now, AnySCIMToken)
	if err != nil || !eff.Ended || eff.Account != "ann" {
		t.Fatalf("the delete = %+v, %v", eff, err)
	}
	if _, err := f.db.SCIMUser(f.p.ID, ann.ID); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("the row after the delete: %v", err)
	}
	if f.identity(t, "s-ann").Username != "ann" || f.tokens(t, "ann") != 0 {
		t.Fatal("the delete unbound ann or left her signed in")
	}
	_, eff, err = f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "ann@acme.example", ExternalID: "s-ann", DisplayName: "Ann"}, f.now, AnySCIMToken)
	if err != nil || eff.Made != "" || eff.Account != "ann" {
		t.Fatalf("the create again = %+v, %v", eff, err)
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM users`); n != users {
		t.Fatalf("%d accounts, want %d", n, users)
	}
}

func TestTwoCreatesOfOnePersonMakeOneAccount(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	f.activate(t, 0)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	effs := make([]SCIMEffect, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, effs[i], errs[i] = f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "kim@acme.example", ExternalID: "s-kim",
				DisplayName: "Kim"}, f.now, AnySCIMToken)
		}()
	}
	wg.Wait()
	ok, dup := 0, 0
	for i, err := range errs {
		switch {
		case err == nil && effs[i].Made == "kim":
			ok++
		case errors.Is(err, ErrSCIMUniqueness):
			dup++
		default:
			t.Fatalf("create %d = %+v, %v", i, effs[i], err)
		}
	}
	if ok != 1 || dup != 1 {
		t.Fatalf("%d made, %d refused", ok, dup)
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM user_identities WHERE subject = 's-kim'`); n != 1 {
		t.Fatalf("%d identities for kim", n)
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM users WHERE username LIKE 'kim%'`); n != 1 {
		t.Fatalf("%d accounts for kim", n)
	}
	if found, total, err := f.db.SCIMUsers(f.p.ID, SCIMFilter{Attr: "externalId", Value: "s-kim"}, 1, 10); err != nil || total != 1 ||
		len(found) != 1 || found[0].Username != "kim" {
		t.Fatalf("a filter for kim = %+v, %d, %v", found, total, err)
	}
}

func TestANewConflictSignsOutOnlyWhileActive(t *testing.T) {
	t.Parallel()
	// Connecting: a conflict, nothing ended; a resolve to another person
	// unbinds and makes nothing.
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	u, eff := f.setExternalID(t, ann.ID, "s-ann-2")
	if u.State != SCIMStateConflict || !scimEffectZero(eff) || f.tokens(t, "ann") != 2 {
		t.Fatalf("a conflict while connecting: %q, %+v, %d sign-ins", u.State, eff, f.tokens(t, "ann"))
	}
	eff, err := f.db.ResolveSCIMConflict(f.p.ID, ann.ID, false, f.now)
	if err != nil || eff.Unbound != "ann" || eff.Made != "" {
		t.Fatalf("a resolve while connecting = %+v, %v", eff, err)
	}
	if u, _ := f.db.SCIMUser(f.p.ID, ann.ID); u.State != SCIMStateOK || u.Subject != "s-ann-2" || u.ConflictReason != "" {
		t.Fatalf("the resolved row = %+v", u)
	}
	if _, err := f.db.ResolveSCIMConflict(f.p.ID, ann.ID, true, f.now); !errors.Is(err, ErrNoSuchSCIM) {
		t.Fatalf("a resolve of a row not in conflict = %v", err)
	}

	// Active: the old subject's sign-ins end; the same person keeps the
	// account under the new value.
	f = newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.member(t, "bea", "s-bea", "Bea")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann = f.push(t, "ann@acme.example", "s-ann", "Ann")
	bea := f.push(t, "bea@acme.example", "s-bea", "Bea")
	f.pushGroup(t, "Sales", ann.ID, bea.ID)
	a := f.activate(t, 0)
	gid := a.GroupChanges[0].GroupID
	u, eff = f.setExternalID(t, ann.ID, "s-ann-2")
	if u.State != SCIMStateConflict || !eff.Conflict || !eff.Ended || eff.Account != "ann" || f.tokens(t, "ann") != 0 {
		t.Fatalf("a conflict while active: %q, %+v, %d sign-ins", u.State, eff, f.tokens(t, "ann"))
	}
	if f.identity(t, "s-ann").LastCheck != "not_in_tenant" {
		t.Fatal("the old subject's answer is not recorded")
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{"bea"}) {
		t.Fatalf("the pushed group during the conflict = %q", got)
	}
	eff, err = f.db.ResolveSCIMConflict(f.p.ID, ann.ID, true, f.now)
	if err != nil || eff.Account != "ann" || eff.Made != "" || eff.Unbound != "" {
		t.Fatalf("resolve as the same person = %+v, %v", eff, err)
	}
	if id := f.identity(t, "s-ann-2"); id.Username != "ann" {
		t.Fatalf("the identity under the new value = %+v", id)
	}
	if _, err := f.db.IdentityBySubject(f.p.ID, "s-ann"); !errors.Is(err, ErrNoSuchIdentity) {
		t.Fatalf("the old subject is still bound: %v", err)
	}
	if u, err := f.db.SCIMBySubject(f.p.ID, "s-ann-2"); err != nil || u.State != SCIMStateOK || u.ConflictReason != "" || u.Username != "ann" {
		t.Fatalf("SCIMBySubject(new) = %+v, %v", u, err)
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{"ann", "bea"}) {
		t.Fatalf("the pushed group after the resolve = %q", got)
	}

	// Another person: the old account is unbound and a new one made.
	if u, eff = f.setExternalID(t, bea.ID, "s-bea-2"); u.State != SCIMStateConflict || !eff.Ended {
		t.Fatalf("bea's conflict: %q, %+v", u.State, eff)
	}
	eff, err = f.db.ResolveSCIMConflict(f.p.ID, bea.ID, false, f.now)
	if err != nil || eff.Unbound != "bea" || eff.Made != "bea-2" || eff.Account != "bea-2" {
		t.Fatalf("resolve as another person = %+v, %v", eff, err)
	}
	if id := f.identity(t, "s-bea-2"); id.Username != "bea-2" {
		t.Fatalf("the new value's identity = %+v", id)
	}
	if ids, _ := f.db.AccountIdentities("bea"); len(ids["bea"]) != 0 {
		t.Fatalf("bea is still bound: %v", ids)
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{"ann", "bea-2"}) {
		t.Fatalf("the pushed group after the second resolve = %q", got)
	}
}

func TestPushedGroups(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	if _, err := f.db.CreateGroup("Sales", "boss", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.CreateGroup("Marketing", "boss", f.now); err != nil {
		t.Fatal(err)
	}
	f.activate(t, 0)

	// Member values naming a group, nobody, or another login's row are
	// ignored.
	other, _ := f.pushGroup(t, "Other")
	execRaw(t, f.db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('other', 'okta', '', '', 0, 1)`)
	foreign, _, err := f.db.SCIMCreateUser("other", SCIMUserInput{UserName: "boss@acme.example", ExternalID: "s-admin"}, f.now, AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	g, eff := f.pushGroup(t, "Sales", ann.ID, other.ID, newSCIMID(), foreign.ID)
	if !slices.Equal(g.Members, []string{ann.ID}) {
		t.Fatalf("the pushed group's stored members = %q", g.Members)
	}
	if len(eff.Groups) != 1 || !eff.Groups[0].Created || eff.Groups[0].Name != "Sales 2" ||
		!slices.Equal(eff.Groups[0].Added, []string{"ann"}) {
		t.Fatalf("the group create's effect = %+v", eff.Groups)
	}
	gid := eff.Groups[0].GroupID
	if got := f.members(t, gid); !slices.Equal(got, []string{"ann"}) {
		t.Fatalf("the pushed group's members = %q", got)
	}

	rename := func(name string) SCIMEffect {
		t.Helper()
		_, eff, err := f.db.SCIMUpdateGroup(f.p.ID, g.ID, func(in *SCIMGroupInput) error {
			in.DisplayName, in.Sent = name, scim.AttrDisplayName
			return nil
		}, f.now, AnySCIMToken)
		if err != nil {
			t.Fatalf("rename to %s: %v", name, err)
		}
		return eff
	}
	eff = rename("Marketing")
	if len(eff.Groups) != 1 || eff.Groups[0].Name != "Marketing 2" || eff.Groups[0].OldName != "Sales 2" {
		t.Fatalf("the rename's effect = %+v", eff.Groups)
	}
	if hg := mustGroupRow(t, f.db, gid); hg.Name != "Marketing 2" || hg.ExternalLabel != "Marketing" {
		t.Fatalf("the renamed group = %+v", hg)
	}
	eff = rename("Design")
	if len(eff.Groups) != 1 || eff.Groups[0].Name != "Design" || eff.Groups[0].OldName != "Marketing 2" {
		t.Fatalf("the second rename's effect = %+v", eff.Groups)
	}

	hg := mustGroupRow(t, f.db, gid)
	if err := f.db.RenameGroup(gid, "Mine"); !errors.Is(err, ErrGroupManaged) {
		t.Fatalf("RenameGroup = %v", err)
	}
	if err := f.db.DeleteGroup(gid, "boss", f.now); !errors.Is(err, ErrGroupManaged) {
		t.Fatalf("DeleteGroup = %v", err)
	}
	if err := f.db.FollowUserGroup(gid, f.p.ID, "T1/G1", "g"); !errors.Is(err, ErrGroupManaged) {
		t.Fatalf("FollowUserGroup = %v", err)
	}
	if err := f.db.UnfollowUserGroup(gid); !errors.Is(err, ErrGroupManaged) {
		t.Fatalf("UnfollowUserGroup = %v", err)
	}
	if err := f.db.AddGroupMember(gid, "boss", "boss", f.now); !errors.Is(err, ErrGroupFollows) {
		t.Fatalf("AddGroupMember = %v", err)
	}
	if err := f.db.RemoveGroupMember(gid, "ann", f.now); !errors.Is(err, ErrGroupFollows) {
		t.Fatalf("RemoveGroupMember = %v", err)
	}
	if got := mustGroupRow(t, f.db, gid); !reflect.DeepEqual(got, hg) {
		t.Fatalf("a refused hand edit changed the group:\n %+v\n %+v", got, hg)
	}
	hand, err := f.db.CreateGroup("Hand", "boss", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.FollowUserGroup(hand.ID, f.p.ID, SCIMGroupPrefix+g.ID, "x"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("a hand follow of a pushed group = %v", err)
	}

	// The Everyone group never follows a pushed group.
	_, eff = f.pushGroup(t, "Everyone", ann.ID)
	if len(eff.Groups) != 1 || eff.Groups[0].GroupID == EveryoneID || eff.Groups[0].Name != "Everyone 2" {
		t.Fatalf("a pushed Everyone = %+v", eff.Groups)
	}
	if e := mustGroupRow(t, f.db, EveryoneID); e.ProviderID != "" || e.ExternalID != "" {
		t.Fatalf("the Everyone group follows %q %q", e.ProviderID, e.ExternalID)
	}

	// A delete deletes the group and its grants.
	share := mustShare(t, f.db, CreateOptions{Name: "plans", Owner: "boss"})
	grantToGroup(t, f.db, share.ID, gid)
	eff, err = f.db.SCIMDeleteGroup(f.p.ID, g.ID, f.now, AnySCIMToken)
	if err != nil || len(eff.Groups) != 1 || !eff.Groups[0].Deleted || eff.Groups[0].GroupID != gid || eff.Groups[0].Name != "Design" {
		t.Fatalf("the group delete = %+v, %v", eff, err)
	}
	if _, err := f.db.Group(gid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the HyperDrop group after the delete: %v", err)
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM share_group_grants WHERE group_id = ?`, gid); n != 0 {
		t.Fatalf("%d grants of the deleted group remain", n)
	}
}

func TestTheEffectNamesTheAccounts(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	const many = 101
	var made []string
	var pushed []string
	for i := range many {
		name := fmt.Sprintf("left%03d", i)
		mustUser(t, f.db, name)
		f.bind(t, name, "s-"+name, "")
		if _, err := f.db.MintTokenCreatedAt(name, "Mac", f.now); err != nil {
			t.Fatal(err)
		}
		u := f.push(t, fmt.Sprintf("p%03d@acme.example", i), fmt.Sprintf("s-p%03d", i), fmt.Sprintf("P%03d", i))
		made, pushed = append(made, fmt.Sprintf("p%03d", i)), append(pushed, u.ID)
	}
	f.pushGroup(t, "One", pushed[0])
	f.pushGroup(t, "Two", pushed[1], pushed[2])

	pv, err := f.db.SCIMPreview(f.p.ID, "boss")
	if err != nil || pv.SignOut != many || len(pv.SignOutNames) != 100 || !slices.IsSorted(pv.SignOutNames) ||
		pv.SignOutNames[0] != "left000" || pv.ToMake != many {
		t.Fatalf("SCIMPreview = %d to sign out (%d named), %d to make, %v", pv.SignOut, len(pv.SignOutNames), pv.ToMake, err)
	}
	a := f.activate(t, many)
	if a.SignedOut != many || len(a.SignedOutNames) != many || a.Made != many || !slices.Equal(a.MadeNames, made) {
		t.Fatalf("ActivateSCIM: %d signed out (%d named), %d made %q", a.SignedOut, len(a.SignedOutNames), a.Made, a.MadeNames)
	}
	if a.Groups != 2 || len(a.GroupChanges) != 2 {
		t.Fatalf("group changes = %+v", a.GroupChanges)
	}
	for _, c := range a.GroupChanges {
		if !c.Created || (c.Name == "One") != (len(c.Added) == 1) {
			t.Fatalf("a group change = %+v", c)
		}
	}

	_, eff, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "zed@acme.example", ExternalID: "s-zed", DisplayName: "Zed"}, f.now, AnySCIMToken)
	if err != nil || eff.Made != "zed" || eff.Account != "zed" {
		t.Fatalf("a create that provisions = %+v, %v", eff, err)
	}
	zed, _ := f.db.SCIMBySubject(f.p.ID, "s-zed")
	if _, _, err := f.db.MintProviderSignInAs(ProviderSignIn{Username: "zed", ProviderID: f.p.ID, Subject: "s-zed", Label: "Phone"}, f.now); err != nil {
		t.Fatal(err)
	}
	if eff := f.setActive(t, zed.ID, false, f.now); eff.Account != "zed" || !eff.Ended {
		t.Fatalf("a deactivation = %+v", eff)
	}
}

func TestNoMassLeaverGuard(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	var rows []SCIMUser
	for i := range 20 {
		name := fmt.Sprintf("m%02d", i)
		f.member(t, name, "s-"+name, "")
		rows = append(rows, f.push(t, name+"@acme.example", "s-"+name, ""))
	}
	f.activate(t, 0)
	users := countRows(t, f.db, `SELECT count(*) FROM users`)
	for i, u := range rows {
		if eff := f.setActive(t, u.ID, false, f.now.Add(time.Minute)); !eff.Ended {
			t.Fatalf("leaver %d: %+v", i, eff)
		}
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM tokens WHERE username LIKE 'm%'`); n != 0 {
		t.Fatalf("%d sign-ins of the leavers remain", n)
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM users`); n != users {
		t.Fatalf("%d accounts, want %d", n, users)
	}
	for i, u := range rows {
		if eff := f.setActive(t, u.ID, true, f.now.Add(2*time.Minute)); !eff.Returned {
			t.Fatalf("return %d: %+v", i, eff)
		}
	}
}

func TestDeactivatingStampsTheLimits(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	annPhone := f.member(t, "ann", "s-ann", "Ann")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	f.pushGroup(t, "Sales", ann.ID)
	a := f.activate(t, 0)
	gid := a.GroupChanges[0].GroupID

	later := f.now.Add(time.Hour)
	if err := f.db.DeactivateSCIM(f.p.ID, later); err != nil {
		t.Fatal(err)
	}
	if p, _ := f.db.LoginProvider(f.p.ID); p.DirectoryState != DirectoryConnecting {
		t.Fatalf("the state after the deactivation = %q", p.DirectoryState)
	}
	end := later.Add(LimitedDeviceFor)
	wantRenewAt(t, "ann's phone", tokenNamedIn(t, mustUserRow(t, f.db, "ann"), TokenHash(annPhone)), &end)
	if _, total, _ := f.db.SCIMUsers(f.p.ID, SCIMFilter{}, 1, 0); total != 2 {
		t.Fatalf("%d rows after the deactivation", total)
	}
	if hg := mustGroupRow(t, f.db, gid); !IsSCIMGroup(hg) || !slices.Equal(f.members(t, gid), []string{"ann"}) {
		t.Fatalf("the pushed group after the deactivation = %+v", hg)
	}
	before := f.snapshot(t)
	if eff := f.setActive(t, ann.ID, false, later); !scimEffectZero(eff) {
		t.Fatalf("a deactivation update while connecting = %+v", eff)
	}
	sameSnapshot(t, "a deactivation update while connecting", before, f.snapshot(t))
	if err := f.db.DeactivateSCIM(f.p.ID, later); err != nil {
		t.Fatalf("deactivating a connecting directory = %v", err)
	}
	if p, _ := f.db.LoginProvider(f.p.ID); p.DirectoryState != DirectoryConnecting {
		t.Fatalf("the state after a second deactivation = %q", p.DirectoryState)
	}
}

func TestTheLoginMayBeOff(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	f.activate(t, 0)
	if _, err := f.db.SetProviderEnabled(f.p.ID, false, limitedIf(true), f.now); err != nil {
		t.Fatal(err)
	}
	_, eff, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "kim@acme.example", ExternalID: "s-kim", DisplayName: "Kim"}, f.now, AnySCIMToken)
	if err != nil || eff.Made != "kim" {
		t.Fatalf("a create with the login off = %+v, %v", eff, err)
	}
	if u := mustUserRow(t, f.db, "kim"); u.PasswordHash != ProviderPasswordMarker {
		t.Fatalf("kim's password = %q", u.PasswordHash)
	}
}

// A deactivation or a delete ends the leaver's sign-ins even when a newer
// answer is recorded; plan 1's rechecks still yield to a newer answer.
func TestAPushNeverYieldsToANewerAnswer(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.member(t, "bea", "s-bea", "Bea")
	f.member(t, "cara", "s-cara", "Cara")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	bea := f.push(t, "bea@acme.example", "s-bea", "Bea")
	f.push(t, "cara@acme.example", "s-cara", "Cara")
	f.activate(t, 0)

	newer := f.now.Add(time.Second)
	for _, s := range []string{"s-ann", "s-bea", "s-cara"} {
		if err := f.db.RecordCheck(f.p.ID, s, "member", false, newer); err != nil {
			t.Fatal(err)
		}
	}
	if eff := f.setActive(t, ann.ID, false, f.now); !eff.Ended || f.tokens(t, "ann") != 0 {
		t.Fatalf("a deactivation behind a newer answer: %+v, %d sign-ins", eff, f.tokens(t, "ann"))
	}
	if id := f.identity(t, "s-ann"); id.LastCheck == "member" {
		t.Fatalf("ann's last check = %q", id.LastCheck)
	}
	if eff, err := f.db.SCIMDeleteUser(f.p.ID, bea.ID, f.now, AnySCIMToken); err != nil || !eff.Ended || f.tokens(t, "bea") != 0 {
		t.Fatalf("a delete behind a newer answer: %+v, %v, %d sign-ins", eff, err, f.tokens(t, "bea"))
	}

	if err := f.db.RecordCheck(f.p.ID, "s-cara", "not_in_tenant", true, f.now); err != nil {
		t.Fatal(err)
	}
	if f.tokens(t, "cara") != 2 || f.identity(t, "s-cara").LastCheck != "member" {
		t.Fatalf("an older recheck changed cara: %d sign-ins, %q", f.tokens(t, "cara"), f.identity(t, "s-cara").LastCheck)
	}
}

// A group the directory deleted while connecting is deleted at the next
// activation, so it does not stay managed and locked.
func TestAGroupDeletedWhileConnectingGoesAtActivation(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	g, _ := f.pushGroup(t, "Sales", ann.ID)
	kept, _ := f.pushGroup(t, "Design", ann.ID)
	a := f.activate(t, 0)
	gid := ""
	for _, c := range a.GroupChanges {
		if c.Name == "Sales" {
			gid = c.GroupID
		}
	}
	if err := f.db.DeactivateSCIM(f.p.ID, f.now); err != nil {
		t.Fatal(err)
	}
	if eff, err := f.db.SCIMDeleteGroup(f.p.ID, g.ID, f.now, AnySCIMToken); err != nil || !scimEffectZero(eff) {
		t.Fatalf("a group delete while connecting = %+v, %v", eff, err)
	}
	if _, err := f.db.Group(gid); err != nil {
		t.Fatalf("the group after a delete while connecting: %v", err)
	}

	a = f.activate(t, 0)
	if _, err := f.db.Group(gid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the orphaned group after the activation: %v", err)
	}
	deleted := false
	for _, c := range a.GroupChanges {
		if c.GroupID == gid {
			deleted = c.Deleted && c.Name == "Sales"
		}
	}
	if !deleted {
		t.Fatalf("the activation's group changes = %+v", a.GroupChanges)
	}
	var keptID string
	if err := f.db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT id FROM groups WHERE external_id = ?`, SCIMGroupPrefix+kept.ID).Scan(&keptID)
	}); err != nil {
		t.Fatalf("the kept group: %v", err)
	}
	if !slices.Equal(f.members(t, keptID), []string{"ann"}) {
		t.Fatalf("the kept group's members = %q", f.members(t, keptID))
	}
}

// pushedGroupID answers the HyperDrop group the pushed group sg names.
func (f actFixture) pushedGroupID(t *testing.T, sg SCIMGroup) string {
	t.Helper()
	got, err := f.db.SCIMGroup(f.p.ID, sg.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	return got.GroupID
}

// Revoking the token releases the groups the login's directory pushed: in the
// revoke's own write each becomes an ordinary group, its members kept, that
// administrators edit by hand, and its pushed group still names it.
// Deactivating keeps them managed; another login's pushed group and a group
// following one of the login's user groups stay as they are. A later token's
// activation takes each released group back for the pushed group that names
// it: managed again, under the directory's name and members, with no second
// group made. A released group an administrator deleted is made again, and
// one whose pushed group the directory deleted stays ordinary.
func TestARevokeReleasesThePushedGroups(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	sales, _ := f.pushGroup(t, "Sales", ann.ID)
	design, _ := f.pushGroup(t, "Design", ann.ID)
	ops, _ := f.pushGroup(t, "Ops", ann.ID)
	gone, _ := f.pushGroup(t, "Gone", ann.ID)
	f.activate(t, 0)
	ids := map[string]string{}
	for _, sg := range []SCIMGroup{sales, design, ops, gone} {
		ids[sg.DisplayName] = f.pushedGroupID(t, sg)
	}

	hand, err := f.db.CreateGroup("Hand", "boss", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.FollowUserGroup(hand.ID, f.p.ID, "T1/G1", "g"); err != nil {
		t.Fatal(err)
	}
	execRaw(t, f.db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('other', 'okta', '', '', 0, 1)`)
	theirs, err := f.db.CreateGroup("Theirs", "boss", f.now)
	if err != nil {
		t.Fatal(err)
	}
	execRaw(t, f.db, `UPDATE groups SET provider_id = 'other', external_id = ? WHERE id = ?`, SCIMGroupPrefix+newSCIMID(), theirs.ID)

	if err := f.db.RenameGroup(ids["Sales"], "Mine"); !errors.Is(err, ErrGroupManaged) {
		t.Fatalf("RenameGroup before the revoke = %v", err)
	}
	if err := f.db.DeactivateSCIM(f.p.ID, f.now); err != nil {
		t.Fatal(err)
	}
	for name, id := range ids {
		if g := mustGroupRow(t, f.db, id); !IsSCIMGroup(g) {
			t.Fatalf("%s after the deactivation = %+v, want managed", name, g)
		}
	}
	if err := f.db.RenameGroup(ids["Sales"], "Mine"); !errors.Is(err, ErrGroupManaged) {
		t.Fatalf("RenameGroup after the deactivation = %v", err)
	}

	if err := f.db.RevokeSCIMToken(f.p.ID, f.now); err != nil {
		t.Fatal(err)
	}
	for name, id := range ids {
		g := mustGroupRow(t, f.db, id)
		if IsSCIMGroup(g) || g.ProviderID != "" || g.ExternalID != "" || g.ExternalLabel != "" || g.Name != name {
			t.Fatalf("%s after the revoke = %+v, want an ordinary group", name, g)
		}
		if got := f.members(t, id); !slices.Equal(got, []string{"ann"}) {
			t.Fatalf("%s's members after the revoke = %q", name, got)
		}
	}
	for _, sg := range []SCIMGroup{sales, design, ops, gone} {
		if id := f.pushedGroupID(t, sg); id != ids[sg.DisplayName] {
			t.Fatalf("the pushed group %s names %q after the revoke, want %s", sg.DisplayName, id, ids[sg.DisplayName])
		}
	}
	if g := mustGroupRow(t, f.db, hand.ID); g.ProviderID != f.p.ID || g.ExternalID != "T1/G1" {
		t.Fatalf("the group following a user group after the revoke = %+v", g)
	}
	if g := mustGroupRow(t, f.db, theirs.ID); !IsSCIMGroup(g) || g.ProviderID != "other" {
		t.Fatalf("another login's pushed group after the revoke = %+v", g)
	}

	if err := f.db.RenameGroup(ids["Sales"], "Mine"); err != nil {
		t.Fatalf("RenameGroup after the revoke = %v", err)
	}
	if err := f.db.AddGroupMember(ids["Sales"], "boss", "boss", f.now); err != nil {
		t.Fatalf("AddGroupMember after the revoke = %v", err)
	}
	if err := f.db.DeleteGroup(ids["Ops"], "boss", f.now); err != nil {
		t.Fatalf("DeleteGroup after the revoke = %v", err)
	}

	if err := f.db.SetSCIMToken(f.p.ID, "hash-2", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SCIMDeleteGroup(f.p.ID, gone.ID, f.now, AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	a := f.activate(t, 0)
	changes := map[string]SCIMGroupChange{}
	for _, c := range a.GroupChanges {
		changes[c.Name] = c
	}
	managedAs := func(id, name string, sg SCIMGroup) {
		t.Helper()
		g := mustGroupRow(t, f.db, id)
		if !IsSCIMGroup(g) || g.ProviderID != f.p.ID || g.ExternalID != SCIMGroupPrefix+sg.ID || g.Name != name ||
			g.ExternalLabel != sg.DisplayName || f.pushedGroupID(t, sg) != id {
			t.Fatalf("%s after the activation = %+v, want managed, following %s", name, g, sg.DisplayName)
		}
		if got := f.members(t, id); !slices.Equal(got, []string{"ann"}) {
			t.Fatalf("%s's members after the activation = %q, want ann", name, got)
		}
	}
	managedAs(ids["Sales"], "Sales", sales)
	if c := changes["Sales"]; c.GroupID != ids["Sales"] || c.Created || c.OldName != "Mine" || !slices.Equal(c.Removed, []string{"boss"}) {
		t.Fatalf("the taken-back Sales's change = %+v", c)
	}
	managedAs(ids["Design"], "Design", design)
	if _, ok := changes["Design"]; ok {
		t.Fatalf("the activation reports the unchanged Design: %+v", a.GroupChanges)
	}
	newOps := f.pushedGroupID(t, ops)
	if newOps == ids["Ops"] || !changes["Ops"].Created || changes["Ops"].GroupID != newOps {
		t.Fatalf("Ops after its released group was deleted: %s, changes %+v", newOps, a.GroupChanges)
	}
	managedAs(newOps, "Ops", ops)
	if g := mustGroupRow(t, f.db, ids["Gone"]); IsSCIMGroup(g) || g.ProviderID != "" || g.Name != "Gone" ||
		!slices.Equal(f.members(t, ids["Gone"]), []string{"ann"}) {
		t.Fatalf("the released group whose pushed group was deleted = %+v with %q, want ordinary with ann", g, f.members(t, ids["Gone"]))
	}
	if n := countRows(t, f.db, `SELECT count(*) FROM groups WHERE name LIKE '% 2'`); n != 0 {
		t.Fatalf("the activation made %d numbered groups beside the released ones", n)
	}
}

// Dropping the login's credentials ends its SCIM token as a revoke does, and
// releases its pushed groups in the same write.
func TestDroppingTheCredentialsReleasesThePushedGroups(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	sales, _ := f.pushGroup(t, "Sales", ann.ID)
	f.activate(t, 0)
	id := f.pushedGroupID(t, sales)
	if _, err := f.db.ClearProviderCredentials(f.p.ID, f.now); err != nil {
		t.Fatal(err)
	}
	if g := mustGroupRow(t, f.db, id); IsSCIMGroup(g) || g.ProviderID != "" || !slices.Equal(f.members(t, id), []string{"ann"}) {
		t.Fatalf("the pushed group after dropping the credentials = %+v with %q", g, f.members(t, id))
	}
}

// Resolving as another person unbinds the old subject at this login alone:
// the account's identity at another login and its sign-ins stay. An account
// bound nowhere else is signed out as an unbind signs out.
func TestAResolveUnbindsOneLogin(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	execRaw(t, f.db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('other', 'okta', '', '', 0, 1)`)
	readyProvider(t, f.db, "other")
	other := LoginProvider{ID: "other"}
	annPhone := f.member(t, "ann", "s-ann", "Ann")
	if err := f.db.BindIdentity(Identity{ProviderID: other.ID, Subject: "o-ann", Username: "ann"}, false, limitedIf(true), f.now); err != nil {
		t.Fatal(err)
	}
	_, oktaPhone, err := f.db.MintProviderSignInAs(ProviderSignIn{Username: "ann", ProviderID: other.ID, Subject: "o-ann",
		Label: "Okta phone", Platform: "ios", Limited: limitedIf(true)}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	caraPhone := f.member(t, "cara", "s-cara", "Cara")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	cara := f.push(t, "cara@acme.example", "s-cara", "Cara")
	f.setExternalID(t, ann.ID, "s-ann-2")
	f.setExternalID(t, cara.ID, "s-cara-2")
	held := f.tokens(t, "ann")

	eff, err := f.db.ResolveSCIMConflict(f.p.ID, ann.ID, false, f.now)
	if err != nil || eff.Unbound != "ann" {
		t.Fatalf("resolve as another person = %+v, %v", eff, err)
	}
	if _, err := f.db.IdentityBySubject(f.p.ID, "s-ann"); !errors.Is(err, ErrNoSuchIdentity) {
		t.Fatalf("the old subject is still bound: %v", err)
	}
	if id, err := f.db.IdentityBySubject(other.ID, "o-ann"); err != nil || id.Username != "ann" {
		t.Fatalf("the other login's identity = %+v, %v", id, err)
	}
	if f.tokens(t, "ann") != held || !f.holds(t, "ann", TokenHash(oktaPhone)) || !f.holds(t, "ann", TokenHash(annPhone)) {
		t.Fatalf("ann's sign-ins after the resolve: %q", methods(t, f.db, "ann"))
	}

	if eff, err := f.db.ResolveSCIMConflict(f.p.ID, cara.ID, false, f.now); err != nil || eff.Unbound != "cara" {
		t.Fatalf("resolve cara as another person = %+v, %v", eff, err)
	}
	if f.holds(t, "cara", TokenHash(caraPhone)) {
		t.Fatalf("cara's sign-ins after the resolve: %q", methods(t, f.db, "cara"))
	}
}

// A create, PUT or PATCH whose match value is a subject another row of the
// login holds, a conflicted row included, is refused.
func TestASubjectIsHeldByOneRow(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	if u, _ := f.setExternalID(t, ann.ID, "s-ann-2"); u.State != SCIMStateConflict || u.Subject != "s-ann" {
		t.Fatalf("ann's row = %+v", u)
	}
	if _, _, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "bea@acme.example", ExternalID: "s-ann"}, f.now, AnySCIMToken); !errors.Is(err, ErrSCIMUniqueness) {
		t.Fatalf("a create naming a held subject = %v", err)
	}
	cara := f.push(t, "cara@acme.example", "s-cara", "Cara")
	before := f.snapshot(t)
	_, _, err := f.db.SCIMUpdateUser(f.p.ID, cara.ID, func(in *SCIMUserInput) error {
		in.ExternalID, in.Sent = "s-ann", scim.AttrExternalID
		return nil
	}, f.now, AnySCIMToken)
	if !errors.Is(err, ErrSCIMUniqueness) {
		t.Fatalf("an update naming a held subject = %v", err)
	}
	sameSnapshot(t, "a refused update", before, f.snapshot(t))
	if u, _ := f.db.SCIMUser(f.p.ID, cara.ID); u.ExternalID != "s-cara" || u.Subject != "s-cara" {
		t.Fatalf("cara's row after the refusal = %+v", u)
	}
}

// A pushed group whose name is taken takes a plain number after the whole
// name, a dot in it included.
func TestAPushedGroupNameTakesANumber(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	if _, err := f.db.CreateGroup("Dept. Sales", "boss", f.now); err != nil {
		t.Fatal(err)
	}
	f.activate(t, 0)
	if _, eff := f.pushGroup(t, "Dept. Sales"); len(eff.Groups) != 1 || eff.Groups[0].Name != "Dept. Sales 2" {
		t.Fatalf("the pushed group = %+v", eff.Groups)
	}
}

// An administrator holding the marker loses every sign-in the login made at
// a deactivation and keeps the marker and the second factor; the server
// still has an administrator.
func TestADeactivatedMarkerAdministrator(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	f.activate(t, 0)
	_, eff, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "kim@acme.example", ExternalID: "s-kim", DisplayName: "Kim"}, f.now, AnySCIMToken)
	if err != nil || eff.Made != "kim" {
		t.Fatalf("the create = %+v, %v", eff, err)
	}
	kim, _ := f.db.SCIMBySubject(f.p.ID, "s-kim")
	execRaw(t, f.db, `UPDATE users SET role = ? WHERE username = 'kim'`, RoleAdmin)
	_, phone, err := f.db.MintProviderSignInAs(ProviderSignIn{Username: "kim", ProviderID: f.p.ID, Subject: "s-kim",
		Label: "Phone", Platform: "ios", Limited: limitedIf(true)}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.linkedPhone(t, "kim", phone)
	enrolAt(t, f.db, "kim", f.now)
	if f.tokens(t, "kim") != 2 {
		t.Fatalf("kim's sign-ins: %q", methods(t, f.db, "kim"))
	}
	before := mustUserRow(t, f.db, "kim")

	if eff := f.setActive(t, kim.ID, false, f.now.Add(time.Minute)); !eff.Ended || f.tokens(t, "kim") != 0 {
		t.Fatalf("the deactivation: %+v, %q", eff, methods(t, f.db, "kim"))
	}
	after := mustUserRow(t, f.db, "kim")
	if after.PasswordHash != ProviderPasswordMarker || after.Role != RoleAdmin || after.TOTPStored != before.TOTPStored ||
		after.TOTPConfirmedAt == nil || !after.TOTPConfirmedAt.Equal(*before.TOTPConfirmedAt) {
		t.Fatalf("kim after the deactivation: role %q, password %q, second factor %v", after.Role, after.PasswordHash, after.TwoFactorEnabled())
	}
	var c adminCount
	if err := f.db.write(func(tx *sql.Tx) error {
		c, err = adminStanding(tx, f.now.Add(time.Minute), "")
		return err
	}); err != nil || c.active != 1 {
		t.Fatalf("adminStanding = %+v, %v", c, err)
	}
}

// Resolving a row whose current value cannot identify anyone is refused.
func TestAResolveOfAnUnusableValue(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	f.setExternalID(t, ann.ID, "s-ann-2")
	if u, _ := f.setExternalID(t, ann.ID, "bad\x01value"); u.State != SCIMStateConflict {
		t.Fatalf("ann's row = %+v", u)
	}
	before := f.snapshot(t)
	if _, err := f.db.ResolveSCIMConflict(f.p.ID, ann.ID, false, f.now); !errors.Is(err, ErrSCIMUnusableMatch) {
		t.Fatalf("a resolve of an unusable value = %v", err)
	}
	if _, err := f.db.ResolveSCIMConflict(f.p.ID, ann.ID, true, f.now); !errors.Is(err, ErrSCIMUnusableMatch) {
		t.Fatalf("a resolve as the same person of an unusable value = %v", err)
	}
	sameSnapshot(t, "a refused resolve", before, f.snapshot(t))
}

// Left and Returned follow the person's membership, not the sign-ins a write
// ended: a member holding no sign-in leaves on a deactivation, a DELETE and
// a new conflict, and returns on a reactivation; a write to a row that did
// not let its person in leaves nobody; a person pushed inactive and let in
// later is provisioned, or admitted under the account bound to its subject,
// and never returns.
func TestLeftAndReturnedFollowMembership(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	for _, n := range []string{"ann", "bea", "cal", "dee"} {
		mustUser(t, f.db, n)
		f.bind(t, n, "s-"+n, "")
	}
	ann := f.push(t, "ann@acme.example", "s-ann", "")
	bea := f.push(t, "bea@acme.example", "s-bea", "")
	cal := f.push(t, "cal@acme.example", "s-cal", "")
	f.activate(t, 0)
	at := f.now.Add(time.Minute)
	for _, n := range []string{"ann", "bea", "cal"} {
		if got := f.tokens(t, n); got != 0 {
			t.Fatalf("%s holds %d sign-ins", n, got)
		}
	}

	if eff := f.setActive(t, ann.ID, false, at); !eff.Left || eff.Ended || eff.Returned || eff.Account != "ann" {
		t.Fatalf("a deactivation with no sign-in = %+v", eff)
	}
	if eff := f.setActive(t, ann.ID, false, at); eff.Left || eff.Returned {
		t.Fatalf("a deactivation of an inactive row = %+v", eff)
	}
	if eff := f.setActive(t, ann.ID, true, at.Add(time.Minute)); !eff.Returned || eff.Left || eff.Made != "" || eff.Account != "ann" {
		t.Fatalf("the reactivation = %+v", eff)
	}
	if eff, err := f.db.SCIMDeleteUser(f.p.ID, bea.ID, at, AnySCIMToken); err != nil || !eff.Left || eff.Ended || eff.Account != "bea" {
		t.Fatalf("a DELETE with no sign-in = %+v, %v", eff, err)
	}
	if u, eff := f.setExternalID(t, cal.ID, "s-cal-2"); u.State != SCIMStateConflict || !eff.Left || eff.Ended || eff.Account != "cal" {
		t.Fatalf("a new conflict with no sign-in: %q, %+v", u.State, eff)
	}

	off := false
	pushOff := func(userName, externalID string) SCIMUser {
		t.Helper()
		u, eff, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: userName, ExternalID: externalID,
			Active: &off}, at, AnySCIMToken)
		if err != nil || eff.Left || eff.Returned || eff.Made != "" {
			t.Fatalf("a create inactive = %+v, %v", eff, err)
		}
		return u
	}
	eve := pushOff("eve@acme.example", "s-eve")
	if eff := f.setActive(t, eve.ID, true, at.Add(time.Minute)); eff.Made == "" || eff.Returned || eff.Left {
		t.Fatalf("a person pushed inactive, let in = %+v", eff)
	}
	dee := pushOff("dee@acme.example", "s-dee")
	if eff := f.setActive(t, dee.ID, true, at.Add(time.Minute)); eff.Made != "" || eff.Returned || eff.Left || eff.Account != "dee" {
		t.Fatalf("a bound person pushed inactive, let in = %+v", eff)
	}
	if eff, err := f.db.SCIMDeleteUser(f.p.ID, eve.ID, at.Add(2*time.Minute), AnySCIMToken); err != nil || !eff.Left {
		t.Fatalf("the DELETE of a provisioned member = %+v, %v", eff, err)
	}
	if u, err := f.db.SCIMUser(f.p.ID, ann.ID); err != nil || !u.Active {
		t.Fatalf("ann after the return = %+v, %v", u, err)
	}
}

// A person the directory signed out comes back whichever way the directory
// lets them in again: a DELETE followed by a new create of the same person,
// and a conflict cleared by the first value sent again, are each a return
// under the account bound to the subject.
func TestAReturnAfterADeleteOrAClearedConflict(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	f.member(t, "ann", "s-ann", "Ann")
	f.member(t, "cal", "s-cal", "Cal")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	cal := f.push(t, "cal@acme.example", "s-cal", "Cal")
	f.activate(t, 0)

	if eff, err := f.db.SCIMDeleteUser(f.p.ID, ann.ID, f.now, AnySCIMToken); err != nil || !eff.Left {
		t.Fatalf("the DELETE = %+v, %v", eff, err)
	}
	_, eff, err := f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "ann@acme.example", ExternalID: "s-ann",
		DisplayName: "Ann"}, f.now.Add(time.Minute), AnySCIMToken)
	if err != nil || !eff.Returned || eff.Made != "" || eff.Account != "ann" {
		t.Fatalf("the create after the DELETE = %+v, %v", eff, err)
	}

	if u, eff := f.setExternalID(t, cal.ID, "s-cal-2"); u.State != SCIMStateConflict || !eff.Left {
		t.Fatalf("the conflict: %q, %+v", u.State, eff)
	}
	if u, eff := f.setExternalID(t, cal.ID, "s-cal"); u.State != SCIMStateOK || !eff.Returned || eff.Made != "" || eff.Account != "cal" {
		t.Fatalf("the conflict cleared: %q, %+v", u.State, eff)
	}

	// A create of a person no account is bound to, or one the directory never
	// signed out, is no return.
	_, eff, err = f.db.SCIMCreateUser(f.p.ID, SCIMUserInput{UserName: "kim@acme.example", ExternalID: "s-kim"}, f.now, AnySCIMToken)
	if err != nil || eff.Returned || eff.Made == "" {
		t.Fatalf("a new person = %+v, %v", eff, err)
	}
}

// The match step a directory's activation waits for is the directory's own:
// recorded with the pushed people there to match (SetSCIMMatchDone), not
// the login's matchDone, which Who can sign in records at setup before any
// directory exists. A directory that goes back to none, and so a new one
// after it, owes the step again.
func TestTheDirectoryOwesItsOwnMatch(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := createKind(t, db, "microsoft")
	readyProvider(t, db, p.ID)
	if err := db.SetProviderMatchDone(p.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMMatchDone(p.ID); !errors.Is(err, ErrNoSCIMToken) {
		t.Fatalf("the match with no directory = %v", err)
	}
	if _, _, err := db.CreateUser("boss", "pw-boss", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "s-admin", Username: "boss"}, true, limitedIf(true), loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMToken(p.ID, "hash-1", loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMMatchDone(p.ID); !errors.Is(err, ErrSCIMNobodyPushed) {
		t.Fatalf("the match with nobody pushed = %v", err)
	}
	if _, _, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: "boss@acme.example", ExternalID: "s-admin"}, loginNow, AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	var nr *SCIMNotReady
	if _, err := db.ActivateSCIM(p.ID, "boss", 0, loginNow); !errors.As(err, &nr) || nr.Reason != "match-first" {
		t.Fatalf("the activation with the login's matchDone alone = %v", err)
	}
	if got, _ := db.LoginProvider(p.ID); got.SCIMMatchDone || !got.MatchDone {
		t.Fatalf("before the directory's match: %+v", got)
	}
	if err := db.SetSCIMMatchDone(p.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); !got.SCIMMatchDone {
		t.Fatal("the directory's match is not recorded")
	}
	if err := db.RevokeSCIMToken(p.ID, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMToken(p.ID, "hash-2", loginNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.SCIMMatchDone {
		t.Fatal("a new directory carries the match of the one before it")
	}
	if _, err := db.ActivateSCIM(p.ID, "boss", 0, loginNow); !errors.As(err, &nr) || nr.Reason != "match-first" {
		t.Fatalf("the activation of the new directory = %v", err)
	}
	if err := db.SetSCIMMatchDone(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ActivateSCIM(p.ID, "boss", 0, loginNow); err != nil {
		t.Fatalf("the activation after the match = %v", err)
	}
}

// A person pushed after the directory's match step was passed, whom
// activating would make an account for (active, a usable id, no account
// bound to it, not in conflict), takes the step back while the server holds
// an account the step lists (UnmatchedTeamAccounts): that person may be one
// of those accounts' owners, so activating waits for the step again. A
// person with an account bound, one pushed inactive, a change to someone
// already counted, and a push with no account to list leave it passed.
func TestALatePushOwesTheMatchAgain(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	p := createKind(t, db, "microsoft")
	readyProvider(t, db, p.ID)
	if _, _, err := db.CreateUser("boss", "pw-boss", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "s-admin", Username: "boss"}, true, limitedIf(true), loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMToken(p.ID, "hash-1", loginNow); err != nil {
		t.Fatal(err)
	}
	push := func(name, subject string, active bool) SCIMUser {
		t.Helper()
		u, _, err := db.SCIMCreateUser(p.ID, SCIMUserInput{UserName: name + "@acme.example", ExternalID: subject, Active: &active},
			loginNow, AnySCIMToken)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	update := func(u SCIMUser, change func(*SCIMUserInput)) {
		t.Helper()
		if _, _, err := db.SCIMUpdateUser(p.ID, u.ID, func(in *SCIMUserInput) error { change(in); return nil }, loginNow, AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}
	passed := func(want bool, what string) {
		t.Helper()
		got, err := db.LoginProvider(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.SCIMMatchDone != want {
			t.Fatalf("%s: the match step passed = %v, want %v", what, got.SCIMMatchDone, want)
		}
	}
	match := func() {
		t.Helper()
		if err := db.SetSCIMMatchDone(p.ID); err != nil {
			t.Fatal(err)
		}
	}
	push("boss", "s-admin", true)
	match()

	push("dana", "s-dana", true)
	passed(true, "a new person with no account here to match")

	if _, _, err := db.CreateUser("carol", "pw-carol", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	if n, err := db.UnmatchedTeamAccounts(); err != nil || n != 1 {
		t.Fatalf("the accounts the step lists = %d, %v; want carol", n, err)
	}
	erin := push("erin", "s-erin", true)
	passed(false, "a new person while carol is unmatched")
	var nr *SCIMNotReady
	if _, err := db.ActivateSCIM(p.ID, "boss", 0, loginNow); !errors.As(err, &nr) || nr.Reason != "match-first" {
		t.Fatalf("the activation after a late push = %v", err)
	}

	match()
	update(erin, func(in *SCIMUserInput) { in.DisplayName, in.Sent = "Erin E", scim.AttrDisplayName })
	passed(true, "a change to a person already counted")
	if _, _, err := db.CreateUser("finn", "pw-finn", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "s-finn", Username: "finn"}, true, limitedIf(true), loginNow); err != nil {
		t.Fatal(err)
	}
	push("finn", "s-finn", true)
	passed(true, "a person whose account is bound")
	gus := push("gus", "s-gus", false)
	passed(true, "a person pushed inactive")
	update(gus, func(in *SCIMUserInput) { on := true; in.Active, in.Sent = &on, scim.AttrActive })
	passed(false, "a person turned active while carol is unmatched")

	match()
	pv, err := db.SCIMPreview(p.ID, "boss")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ActivateSCIM(p.ID, "boss", pv.SignOut, loginNow); err != nil {
		t.Fatalf("the activation after the step passed again = %v", err)
	}
}

// An activation lets each bound person in as a push does: a person an
// earlier activation or a deactivation push signed out, pushed active again
// while the directory was back to connecting, is recorded a member and named
// in ReturnedNames; a person pushed for the first time is made an account
// and is no return, and a bound person never answered about is no return.
func TestAnActivationRecordsWhoReturns(t *testing.T) {
	t.Parallel()
	f := newActFixture(t)
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	mustUser(t, f.db, "ann")
	f.bind(t, "ann", "s-ann", "Ann")
	ann := f.push(t, "ann@acme.example", "s-ann", "Ann")
	f.member(t, "dee", "s-dee", "Dee")
	if a := f.activate(t, 1); !slices.Equal(a.SignedOutNames, []string{"dee"}) || len(a.ReturnedNames) != 0 {
		t.Fatalf("the first activation = %+v", a)
	}
	at := f.now.Add(time.Minute)
	if eff := f.setActive(t, ann.ID, false, at); !eff.Left {
		t.Fatalf("ann's deactivation = %+v", eff)
	}
	if err := f.db.DeactivateSCIM(f.p.ID, at); err != nil {
		t.Fatal(err)
	}
	if eff := f.setActive(t, ann.ID, true, at); eff.Returned || eff.Made != "" {
		t.Fatalf("ann pushed active while connecting = %+v", eff)
	}
	f.push(t, "dee@acme.example", "s-dee", "Dee")
	f.push(t, "kim@acme.example", "s-kim", "Kim")
	if got := f.identity(t, "s-ann").LastCheck; got != scimCheckDeactivated {
		t.Fatalf("ann's answer before the activation = %q", got)
	}
	if got := f.identity(t, "s-dee").LastCheck; got != scimCheckNotInTenant {
		t.Fatalf("dee's answer before the activation = %q", got)
	}

	a := f.activate(t, 0)
	if !slices.Equal(a.ReturnedNames, []string{"ann", "dee"}) || len(a.MadeNames) != 1 || a.Made != 1 {
		t.Fatalf("the activation again = %+v", a)
	}
	for _, s := range []string{"s-ann", "s-dee", "s-admin", "s-kim"} {
		if id := f.identity(t, s); id.LastCheck != scimCheckMember || id.LastCheckAt == nil {
			t.Fatalf("%s's answer after the activation = %q at %v", s, id.LastCheck, id.LastCheckAt)
		}
	}
}
