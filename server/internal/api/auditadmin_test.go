package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/webbundle"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/totp"
)

// The Administration, Directory and Shares entries: each row drives one
// action through its route, or through the pass that makes it, and names
// the entries it owes in its group.

// rowTime is how wantEntries reads a time in a changed field's value: the
// moment an expiry or a scheduled change lands depends on the clock the
// handler read.
const rowTime = "<time>"

// anyTime is d with a FieldChanged or SettingChanged value that is a time
// read as rowTime.
func anyTime(d auditlog.Detail) auditlog.Detail {
	at := func(v string) string {
		if _, err := time.Parse(time.RFC3339, v); err == nil {
			return rowTime
		}
		return v
	}
	switch x := d.(type) {
	case auditlog.FieldChanged:
		x.Old, x.New = at(x.Old), at(x.New)
		return x
	case auditlog.SettingChanged:
		x.Old, x.New = at(x.Old), at(x.New)
		return x
	}
	return d
}

// useOIDC moves the row onto a loginTestFixture (an OpenID Connect issuer,
// the seeded admin signed in on the web and elevated), its audit log as the
// row's: on when the row's is, every entry recorded in the row's got, the
// row's build counter carried over, and its handler wrapped by x.wrap.
func (x *rowFix) useOIDC(t *testing.T) {
	t.Helper()
	s := newLoginTestFixture(t)
	s.f.hd.auditLog.Close()
	s.f.hd.auditLog = auditlog.New(auditlog.Options{Dir: s.f.dir, Now: x.clock.now})
	t.Cleanup(s.f.hd.auditLog.Close)
	s.f.hd.auditAppended = x.f.hd.auditAppended
	s.f.hd.auditBuilt = x.f.hd.auditBuilt
	if x.f.hd.auditLog.On() {
		auditOn(t, s.f.hd)
	}
	if x.wrap != nil {
		s.f.h = x.wrap(s.f.h)
	}
	x.slackFlow.f = s.f
	x.oidc = &s
}

// admin is a request by the seeded admin's device token, with its step-up
// added on a route that takes one (doReq).
func (x *rowFix) admin(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, x.f.h, method, path, testToken, body)
}

// alice is a request by alice's device token.
func (x *rowFix) alice(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, x.f.h, method, path, x.f.aliceDevice, body)
}

// adminDid is an entry of the seeded admin's.
func adminDid(action, target string, d auditlog.Detail) entryWant {
	return entryWant{Kind: auditlog.KindUser, Actor: metadb.DefaultAdminName, Action: action, Result: "ok", Target: target, Detail: d}
}

// aliceDid is an entry of alice's about the share named share and the file
// at file.
func aliceChanged(action, share, file string, d auditlog.Detail) entryWant {
	return entryWant{Kind: auditlog.KindUser, Actor: "alice", Action: action, Result: "ok", Share: share, File: file, Detail: d}
}

// directoryDid is an entry of the company login's directory.
func directoryDid(action, target string, d auditlog.Detail) entryWant {
	return entryWant{Kind: auditlog.KindDirectory, Action: action, Result: "ok", Target: target, Detail: d}
}

func field(name, old, new string) auditlog.FieldChanged {
	return auditlog.FieldChanged{Field: name, Old: old, New: new}
}

func setting(name, old, new string) auditlog.SettingChanged {
	return auditlog.SettingChanged{Field: name, Old: old, New: new}
}

// newGroup is a group named name with members, created through the store,
// its id kept in vals["group"].
func newGroup(t *testing.T, x *rowFix, name string, members ...string) {
	t.Helper()
	g, err := x.f.db.CreateGroup(name, metadb.DefaultAdminName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if err := x.f.db.AddGroupMember(g.ID, m, metadb.DefaultAdminName, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	x.vals["group"] = g.ID
}

// followEng makes the group Eng follow the user group @eng (anna and bob)
// of the fixture's login, alice bound to anna and carol to bob.
func followEng(t *testing.T, x *rowFix) {
	t.Helper()
	x.f.hd.logins.clock = slacktest.NewClock(time.Now())
	aliceSlack(t, x)
	seedUser(t, x.f.db, "carol")
	bindTo(t, x.f, x.id, "carol", bob.ID)
	x.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID, bob.ID)
	newGroup(t, x, "Eng")
}

// slackOnly makes name an account bound to subject at the fixture's login,
// holding no password, signed in on a device.
func slackOnly(t *testing.T, x *rowFix, name, subject string) {
	t.Helper()
	seedUser(t, x.f.db, name)
	bindTo(t, x.f, x.id, name, subject)
}

// freshLogin deletes the fixture's login, so another can be created.
func freshLogin(t *testing.T, x *rowFix) {
	t.Helper()
	if err := x.f.db.DeleteLoginProvider(x.id); err != nil {
		t.Fatal(err)
	}
	x.f.hd.logins.forget(x.id)
}

// createdLogin creates a Slack login over the API and keeps its id in
// vals["login"].
func createdLogin(t *testing.T, x *rowFix) {
	t.Helper()
	freshLogin(t, x)
	rec := x.admin(t, "POST", "/api/login-providers", `{"kind":"slack","defaultQuotaBytes":0}`)
	must(t, "create", rec, 201)
	var p providerOut
	unmarshal(t, rec, &p)
	x.vals["login"] = p.ID
}

// pickBob picks bob at the fixture's login through the store.
func pickBob(t *testing.T, x *rowFix) {
	t.Helper()
	if _, err := x.f.db.PutPick(metadb.Pick{ProviderID: x.id, Subject: bob.ID, DisplayName: bob.RealName,
		PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

// adminRows is every action of the spec's Administration list and every
// company-login act, driven through its route.
var adminRows = []auditRow{
	{
		Name:  "an account created",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "create", x.admin(t, "POST", "/api/users", `{"username":"carol","password":"`+rowNewPassword+`","quotaBytes":0}`), 201)
		},
		Want: []entryWant{adminDid(auditlog.ActUserCreated, "carol", nil)},
	},
	{
		Name:  "an account's limits edited: one entry per field",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "edit", x.admin(t, "PATCH", "/api/users/alice", `{"quotaBytes":1000,"noEmbed":true,"disabled":true,"displayName":"Alice Liddell"}`), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActUserEdited, "alice", field("quotaBytes", "0", "1000")),
			adminDid(auditlog.ActUserEdited, "alice", field("noEmbed", "false", "true")),
			adminDid(auditlog.ActUserEdited, "alice", field("disabled", "false", "true")),
			adminDid(auditlog.ActUserEdited, "alice", field("displayName", "", "Alice Liddell")),
		},
	},
	{
		Name:  "an account's expiry set",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			at := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
			must(t, "edit", x.admin(t, "PATCH", "/api/users/alice", `{"accountExpiresAt":"`+at+`"}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActUserEdited, "alice", field("accountExpiresAt", "", rowTime))},
	},
	{
		Name:  "an account deleted",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "delete", x.admin(t, "DELETE", "/api/users/alice", ""), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActUserDeleted, "alice", nil)},
	},
	{
		Name:  "a role changed",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "promote", x.admin(t, "PATCH", "/api/users/alice", `{"role":"admin"`+adminStepUp(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActRoleChanged, "alice", field("role", "user", "admin"))},
	},
	{
		Name:  "sign-in turned off",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "off", x.admin(t, "PATCH", "/api/users/alice", `{"signInOff":true`+adminStepUp(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActSignInOff, "alice", nil)},
	},
	{
		Name:  "sign-in turned back on",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			if err := x.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "on", x.admin(t, "PATCH", "/api/users/alice", `{"signInOff":false`+adminStepUp(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActSignInOn, "alice", nil)},
	},
	{
		Name:  "an account's server folders changed",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "folders", x.admin(t, "PATCH", "/api/users/alice", `{"sourceRoots":["photos","music"]}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActSourceRootsChanged, "alice", field("sourceRoots", "", "music, photos"))},
	},
	{
		Name:  "an account's groups set",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			newGroup(t, x, "Design", "alice")
			x.vals["design"] = x.vals["group"]
			newGroup(t, x, "Ops")
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "groups", x.admin(t, "PATCH", "/api/users/alice", `{"groups":["`+x.vals["group"]+`"]}`), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActGroupMemberAdded, "alice", field("group", "", "Ops")),
			adminDid(auditlog.ActGroupMemberRemoved, "alice", field("group", "Design", "")),
		},
	},
	{
		Name:  "an admin resets another account's password",
		Group: auditlog.GroupSecurity,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "reset", x.admin(t, "PATCH", "/api/users/alice", `{"password":"`+rowNewPassword+`"}`), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActRecoveryCodeUsed, "", nil),
			adminDid(auditlog.ActPasswordReset, "alice", nil),
		},
	},
	{
		Name:  "an admin resets another account's second factor",
		Group: auditlog.GroupSecurity,
		Setup: aliceTOTP,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "reset", x.admin(t, "DELETE", "/api/users/alice/totp", ""), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActRecoveryCodeUsed, "", nil),
			adminDid(auditlog.ActTwoFactorReset, "alice", nil),
		},
	},
	{
		Name:  "a group created",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "create", x.admin(t, "POST", "/api/groups", `{"name":"Design"}`), 201)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupCreated, "Design", nil)},
	},
	{
		Name:  "a group renamed: the name it had",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { newGroup(t, x, "Design") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "rename", x.admin(t, "PATCH", "/api/groups/"+x.vals["group"], `{"name":"Studio"}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupRenamed, "Design", field("name", "Design", "Studio"))},
	},
	{
		Name:  "a group deleted",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { newGroup(t, x, "Design") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "delete", x.admin(t, "DELETE", "/api/groups/"+x.vals["group"], ""), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupDeleted, "Design", nil)},
	},
	{
		Name:  "a member added to a group",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { newGroup(t, x, "Design") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "add", x.admin(t, "PUT", "/api/groups/"+x.vals["group"]+"/members/alice", ""), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupMemberAdded, "alice", field("group", "", "Design"))},
	},
	{
		Name:  "a member removed from a group",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { newGroup(t, x, "Design", "alice") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "remove", x.admin(t, "DELETE", "/api/groups/"+x.vals["group"]+"/members/alice", ""), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupMemberRemoved, "alice", field("group", "Design", ""))},
	},
	{
		Name:  "a group made to follow a user group",
		Group: auditlog.GroupAdmin,
		Setup: followEng,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "follow", x.admin(t, "PATCH", "/api/groups/"+x.vals["group"],
				`{"follows":{"provider":"`+x.id+`","userGroup":"T1/S1"}}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupFollows, "Eng", field("follows", "", "@eng"))},
	},
	{
		Name:  "a group made to follow nothing",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			followEng(t, x)
			must(t, "follow", x.admin(t, "PATCH", "/api/groups/"+x.vals["group"],
				`{"follows":{"provider":"`+x.id+`","userGroup":"T1/S1"}}`), 200)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "unfollow", x.admin(t, "PATCH", "/api/groups/"+x.vals["group"], `{"follows":null}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupFollows, "Eng", field("follows", "@eng", ""))},
	},
	{
		Name:  "a settings change: one entry per field that changed",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "settings", x.admin(t, "PATCH", "/api/server/settings",
				`{"desktopSignIn":false,"codeSignIn":true,"whoSeesWhom":"everyone","requireTwoFactor":false}`), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActSettingChanged, "", setting("desktopSignIn", "true", "false")),
			adminDid(auditlog.ActSettingChanged, "", setting("codeSignIn", "false", "true")),
			adminDid(auditlog.ActSettingChanged, "", setting("whoSeesWhom", "group", "everyone")),
		},
	},
	{
		Name:  "the default groups set",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { newGroup(t, x, "Design") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "settings", x.admin(t, "PATCH", "/api/server/settings", `{"defaultGroups":["`+x.vals["group"]+`"]}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActSettingChanged, "", setting("defaultGroups", "", "Design"))},
	},
	{
		Name:  "sharing paused",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "pause", x.admin(t, "POST", "/api/server/sharing-pause", `{"paused":true}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActSharingPaused, "", nil)},
	},
	{
		Name:  "sharing resumed",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			if err := x.f.db.PauseSharing(time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "resume", x.admin(t, "POST", "/api/server/sharing-pause", `{"paused":false}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActSharingResumed, "", nil)},
	},
	{
		Name:  "the domain changed",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "domain", x.admin(t, "PUT", "/api/domain", `{"domain":"files.example.org","adopt":true}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActDomainChanged, "", setting("domain", webAppHost, "files.example.org"))},
	},
	{
		Name:  "a web bundle installed by hand",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			archive := webArchive(t, map[string]string{"index.html": "by hand"})
			sig, err := webbundle.Sign(webTestKey, "1.0.0", 4, "2.0.0", archive)
			if err != nil {
				t.Fatal(err)
			}
			must(t, "install", manualInstall(t, x.f.h, testToken, "version=1.0.0&build=4&contract=2.0.0", archive, sig), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActServerUpdated, "web", setting("version", "dev", "1.0.0"))},
	},
	{
		Name:  "a company login created",
		Group: auditlog.GroupAdmin,
		Setup: freshLogin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "create", x.admin(t, "POST", "/api/login-providers", `{"kind":"slack","defaultQuotaBytes":0}`), 201)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginCreated, "Slack", nil)},
	},
	{
		Name:  "a company login's credentials saved by an admin",
		Group: auditlog.GroupAdmin,
		Setup: createdLogin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "credentials", x.admin(t, "POST", providerPath(x.vals["login"], "/credentials"), credsBody(t)), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginCredentials, slacktest.TeamName, nil)},
	},
	{
		Name:  "pending credentials typed by an admin, a test sign-in, the adoption",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			x.useOIDC(t)
			x.vals["login"] = x.oidc.createKind(t, "oidc")
		},
		Do: func(t *testing.T, x *rowFix) {
			body := jsonBody(t, pasteFields("oidc", x.oidc.op), false)
			body = strings.TrimSuffix(body, "}") + `,"currentPassword":"` + testAdminPassword + `"}`
			must(t, "credentials", x.f.req(t, "POST", providerPath(x.vals["login"], "/credentials"), x.oidc.session, body), 200)
			landsOn(t, x.oidc.testSignIn(t, x.vals["login"]), "/app/admin/teams/logins?tested="+x.vals["login"])
		},
		Want: []entryWant{
			adminDid(auditlog.ActLoginCredentials, "OpenID Connect", nil),
			adminDid(auditlog.ActLoginTested, providerLabel, nil),
			adminDid(auditlog.ActLoginCredentialsAdopted, providerLabel, nil),
			adminDid(auditlog.ActIdentityLinked, metadb.DefaultAdminName, field("identity", "", providerLabel)),
		},
	},
	{
		Name:  "pending credentials discarded",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			if err := x.f.db.SavePendingCredentials(x.id, metadb.PendingCredentials{ClientID: "MARK-client",
				ClientSecret: "MARK-secret", Label: "Pending"}); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "discard", x.admin(t, "DELETE", providerPath(x.id, "/credentials"), `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActLoginCredentialsDiscarded, providerLabel, auditlog.SignedOut{N: 0}),
			adminDid(auditlog.ActLoginSetting, providerLabel, field("directory", "active", "none")),
		},
	},
	{
		Name:  "a company login turned off with two accounts signed in",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			slackOnly(t, x, "carol", anna.ID)
			slackOnly(t, x, "dave", bob.ID)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "off", x.admin(t, "PATCH", providerPath(x.id, ""), `{"enabled":false,`+stepUpOnly(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginDisabled, providerLabel, auditlog.SignedOut{N: 2})},
	},
	{
		Name:  "a company login turned on, its pick messaged",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			if _, err := x.f.db.SetProviderEnabled(x.id, false, nil, time.Now()); err != nil {
				t.Fatal(err)
			}
			pickBob(t, x)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "on", x.admin(t, "PATCH", providerPath(x.id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginEnabled, providerLabel, auditlog.Messaged{N: 1})},
	},
	{
		Name:  "a company login's setting changed",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "patch", x.admin(t, "PATCH", providerPath(x.id, ""), `{"defaultQuotaBytes":5,"matchDone":true}`), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActLoginSetting, providerLabel, field("matchDone", "false", "true")),
			adminDid(auditlog.ActLoginSetting, providerLabel, field("defaultQuotaBytes", "1073741824", "5")),
		},
	},
	{
		Name:  "a company login's directory removed",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			freshLogin(t, x)
			p, err := x.f.db.CreateLoginProvider("google", 0, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := x.f.db.SetDirectoryState(p.ID, metadb.DirectoryActive, time.Now()); err != nil {
				t.Fatal(err)
			}
			x.vals["login"] = p.ID
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "directory", x.admin(t, "POST", providerPath(x.vals["login"], "/directory"), `{"active":false,`+stepUpOnly(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginSetting, "Google Workspace", field("directory", "active", "none"))},
	},
	{
		Name:  "a SCIM token minted",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { x.vals["scim"] = readySCIMLogin(t, x.f) },
		Do: func(t *testing.T, x *rowFix) {
			rec := x.admin(t, "POST", providerPath(x.vals["scim"], "/scim-token"), withStepUpIn(t, "{}"))
			must(t, "mint", rec, 200)
			var out scimMinted
			unmarshal(t, rec, &out)
			x.vals["secret"] = out.Token
		},
		Want: []entryWant{adminDid(auditlog.ActSCIMTokenMinted, providerLabel, nil)},
	},
	{
		Name:  "a SCIM token revoked",
		Group: auditlog.GroupAdmin,
		Setup: scimReady,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "revoke", x.admin(t, "DELETE", providerPath(x.vals["scim"], "/scim-token"), withStepUpIn(t, "{}")), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActSCIMTokenRevoked, providerLabel, nil),
			adminDid(auditlog.ActLoginSetting, providerLabel, field("directory", "connecting", "none")),
		},
	},
	{
		Name:  "a SCIM directory's match step passed",
		Group: auditlog.GroupAdmin,
		Setup: scimPushed,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "match", x.admin(t, "PATCH", providerPath(x.vals["scim"], ""), `{"directoryMatchDone":true}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginSetting, providerLabel, field("directoryMatchDone", "false", "true"))},
	},
	{
		Name:  "a SCIM directory activated",
		Group: auditlog.GroupAdmin,
		Setup: scimReady,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "activate", x.admin(t, "POST", directoryPath(x.vals["scim"]), withStepUpIn(t, `{"active":true,"signOut":0}`)), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActLoginSetting, providerLabel, field("directory", "connecting", "active")),
			adminDid(auditlog.ActLoginSetting, providerLabel, field("autoCreate", "true", "false")),
		},
	},
	{
		Name:  "a SCIM directory deactivated",
		Group: auditlog.GroupAdmin,
		Setup: scimActivated,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "deactivate", x.admin(t, "POST", directoryPath(x.vals["scim"]), withStepUpIn(t, `{"active":false}`)), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginSetting, providerLabel, field("directory", "active", "connecting"))},
	},
	{
		Name:  "a SCIM conflict resolved as the same person",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { scimConflicted(t, x, "Eve") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "resolve", x.admin(t, "POST", scimResolvePath(x), withStepUpIn(t, `{"samePerson":true}`)), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActIdentityLinked, "eve", field("identity", "", providerLabel))},
	},
	{
		Name:  "a SCIM conflict resolved as another person",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) { scimConflicted(t, x, "Eve") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "resolve", x.admin(t, "POST", scimResolvePath(x), withStepUpIn(t, `{"samePerson":false}`)), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActIdentityUnlinked, "eve", field("identity", providerLabel, ""))},
	},
	{
		Name:  "a company login's credentials cleared with a SCIM token",
		Group: auditlog.GroupAdmin,
		Setup: scimReady,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "clear", x.admin(t, "DELETE", providerPath(x.vals["scim"], "/credentials"), withStepUpIn(t, "{}")), 200)
		},
		Want: []entryWant{
			adminDid(auditlog.ActLoginCredentialsDiscarded, providerLabel, auditlog.SignedOut{N: 0}),
			adminDid(auditlog.ActSCIMTokenRevoked, providerLabel, nil),
			adminDid(auditlog.ActLoginSetting, providerLabel, field("directory", "connecting", "none")),
		},
	},
	{
		Name:  "a company login deleted",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "delete", x.admin(t, "DELETE", providerPath(x.id, ""), `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginDeleted, providerLabel, nil)},
	},
	{
		Name:  "a paste link minted",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "link", x.admin(t, "POST", providerPath(x.id, "/setup-link"), `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginSetupLink, providerLabel, nil)},
	},
	{
		Name:  "credentials pasted through the paste link: a visitor, never the link",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			raw, err := x.f.db.MintSetupLink(x.id, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			x.vals["raw"] = raw
		},
		Do: func(t *testing.T, x *rowFix) {
			rec := x.web(t, "POST", "/api/web/login-setup/"+x.vals["raw"], "", `{"clientId":"`+slacktest.ClientID+
				`","clientSecret":"`+slacktest.ClientSecret+`","rosterToken":"`+slacktest.BotToken+`"}`)
			must(t, "paste", rec, 200)
		},
		Want: []entryWant{{Kind: auditlog.KindVisitor, Action: auditlog.ActLoginCredentials, Result: "ok", Target: providerLabel}},
	},
	{
		Name:  "a pick added",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "pick", x.admin(t, "POST", providerPath(x.id, "/picks"), `{"subjects":["`+bob.ID+`"],"quotaBytes":0}`), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginPickAdded, bob.RealName, nil)},
	},
	{
		Name:  "a pick messaged",
		Group: auditlog.GroupAdmin,
		Setup: pickBob,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "message", x.admin(t, "POST", providerPath(x.id, "/picks/"+bob.ID+"/message"), ""), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginPickMessaged, bob.RealName, nil)},
	},
	{
		Name:  "a pick removed",
		Group: auditlog.GroupAdmin,
		Setup: pickBob,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "remove", x.admin(t, "DELETE", providerPath(x.id, "/picks/"+bob.ID), ""), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActLoginPickRemoved, bob.RealName, nil)},
	},
	{
		Name:  "an identity connected by the person",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			session := x.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
			x.next()
			landsOn(t, x.connect(t, session, adminConnect(t, false), boss.ID), "/app/account?connected="+x.id)
		},
		Want: []entryWant{adminDid(auditlog.ActIdentityLinked, metadb.DefaultAdminName, field("identity", "", providerLabel))},
	},
	{
		Name:  "an identity connected by an admin",
		Group: auditlog.GroupAdmin,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "link", x.admin(t, "POST", "/api/users/alice/identities", `{"provider":"`+x.id+`","subject":"`+anna.ID+`"`+adminStepUp(t)+`}`), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActIdentityLinked, "alice", field("identity", "", providerLabel))},
	},
	{
		Name:  "an identity connected during a sign-in",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			if err := x.f.db.SetProviderAdmission(x.id, true, 0); err != nil {
				t.Fatal(err)
			}
			rec, cookie := x.signIn(t, anna.ID, false)
			landsOn(t, rec, "/app/sign-in?step=choose")
			must(t, "choose", x.post(t, "/api/web/login/choose", cookie, `{"create":false}`), 200)
			x.vals["cookie"] = cookie
		},
		Do: func(t *testing.T, x *rowFix) {
			session := x.f.signIn(t, false)
			must(t, "connect", x.f.req(t, "POST", connectPath(x.id), session, `{"dropPassword":true,"parked":true}`,
				withCookie(loginCookie, x.vals["cookie"])), 204)
		},
		Want: []entryWant{{Kind: auditlog.KindUser, Actor: "alice", Action: auditlog.ActIdentityLinked, Result: "ok",
			Target: "alice", Detail: field("identity", "", providerLabel)}},
	},
	{
		Name:  "an identity disconnected",
		Group: auditlog.GroupAdmin,
		Setup: aliceSlack,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "unlink", x.admin(t, "DELETE", "/api/users/alice/identities/"+x.id, ""), 204)
		},
		Want: []entryWant{adminDid(auditlog.ActIdentityUnlinked, "alice", field("identity", providerLabel, ""))},
	},
}

// rowShare creates a share named name as alice with body's other fields
// (a JSON object's members, "" for none) and keeps its id in vals[key].
func rowShare(t *testing.T, x *rowFix, key, name, body string) {
	t.Helper()
	b := `{"name":"` + name + `"`
	if body != "" {
		b += "," + body
	}
	rec := x.alice(t, "POST", "/api/shares", b+"}")
	must(t, "create "+name, rec, 201)
	var out struct{ ID string }
	unmarshal(t, rec, &out)
	x.vals[key] = out.ID
}

// putFile uploads content to rel in the share id as alice, in one range of
// the upload session session.
func putFile(t *testing.T, x *rowFix, id, rel, content, session string) {
	t.Helper()
	r := httptest.NewRequest("PUT", "/api/shares/"+id+"/files/"+rel, strings.NewReader(content))
	r.Header.Set("Authorization", "Bearer "+x.f.aliceDevice)
	r.Header.Set("Upload-Range", "0-"+strconv.Itoa(len(content)))
	r.Header.Set("Upload-Total", strconv.Itoa(len(content)))
	r.Header.Set("Upload-Session", session)
	rec := httptest.NewRecorder()
	x.f.h.ServeHTTP(rec, r)
	if rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("upload %s = %d %s", rel, rec.Code, rec.Body)
	}
}

// putReplacing uploads content to rel in the share id as alice with the
// replace query query (replaces=<path> or replaceAll=1).
func putReplacing(t *testing.T, x *rowFix, id, rel, query, content string) {
	t.Helper()
	putFile(t, x, id, rel+"?"+query, content, "replace-"+rel)
}

// reportShare is alice's share Report holding a.txt, its id in vals["id"].
func reportShare(t *testing.T, x *rowFix) {
	t.Helper()
	rowShare(t, x, "id", "Report", "")
	putFile(t, x, x.vals["id"], "a.txt", "alpha", "session-a")
}

// shareBob makes bob an account alice sees.
func shareBob(t *testing.T, x *rowFix) {
	t.Helper()
	seedUser(t, x.f.db, "bob")
	if err := x.f.db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// fileSlug is the slug of rel in the share id.
func fileSlug(t *testing.T, x *rowFix, id, rel string) string {
	t.Helper()
	f, err := x.f.db.File(id, rel)
	if err != nil {
		t.Fatal(err)
	}
	return f.Slug
}

// liveShare starts alice's live share Live of a.txt and keeps its id in
// vals["live"].
func liveShare(t *testing.T, x *rowFix) {
	t.Helper()
	rec := x.alice(t, "POST", "/api/live-share", `{"name":"Live","files":[{"path":"a.txt","size":5,"mtime":"2026-01-02T03:04:05Z"}]}`)
	must(t, "live", rec, 201)
	var out struct{ ID string }
	unmarshal(t, rec, &out)
	x.vals["live"] = out.ID
}

// shareRows is every action of the spec's Shares list, driven through its
// route as alice.
var shareRows = []auditRow{
	{
		Name:  "a share created",
		Group: auditlog.GroupShare,
		Do:    func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Report", "") },
		Want:  []entryWant{aliceChanged(auditlog.ActShareCreated, "Report", "", auditlog.ShareMade{Kind: "files", Links: true})},
	},
	{
		Name:  "a text share created",
		Group: auditlog.GroupShare,
		Do: func(t *testing.T, x *rowFix) {
			rowShare(t, x, "id", "Note", `"text":true,"files":[{"path":"note.txt","size":3}]`)
		},
		Want: []entryWant{aliceChanged(auditlog.ActShareCreated, "Note", "", auditlog.ShareMade{Kind: "text", Links: true})},
	},
	{
		Name:  "an inbox created",
		Group: auditlog.GroupShare,
		Do:    func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Drop", `"receive":true`) },
		Want:  []entryWant{aliceChanged(auditlog.ActInboxCreated, "Drop", "", nil)},
	},
	{
		Name:  "a share deleted",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Report", "") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "delete", x.alice(t, "DELETE", "/api/shares/"+x.vals["id"], ""), 204)
		},
		Want: []entryWant{aliceChanged(auditlog.ActShareDeleted, "Report", "", nil)},
	},
	{
		Name:  "a share renamed: the name it had",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Report", "") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "rename", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"name":"Final"}`), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActShareRenamed, "Report", "", field("name", "Report", "Final"))},
	},
	{
		Name:  "links off, a password, an expiry in one edit",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Report", "") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "edit", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"],
				`{"linksOff":true,"password":"MARK-share-pw","expiresInSeconds":86400}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActLinksOff, "Report", "", nil),
			aliceChanged(auditlog.ActPasswordSet, "Report", "", nil),
			aliceChanged(auditlog.ActExpirySet, "Report", "", field("expiresAt", "", rowTime)),
		},
	},
	{
		Name:  "links on, the password cleared",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			rowShare(t, x, "id", "Report", `"password":"MARK-share-pw"`)
			must(t, "off", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"linksOff":true}`), 200)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "edit", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"linksOff":false,"password":""}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActLinksOn, "Report", "", nil),
			aliceChanged(auditlog.ActPasswordCleared, "Report", "", nil),
		},
	},
	{
		Name:  "a password and an expiry scheduled",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Report", "") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "edit", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"],
				`{"password":"MARK-share-pw","expiresInSeconds":3600,"applyInSeconds":600}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActPasswordSet, "Report", "", field("scheduled", "", rowTime)),
			aliceChanged(auditlog.ActExpirySet, "Report", "", field("scheduled", "", rowTime)),
		},
	},
	{
		Name:  "what the link opens changed",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "edit", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"listing":true}`), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActOpensChanged, "Report", "", field("opens", "file", "listing"))},
	},
	{
		Name:  "an inbox closed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Drop", `"receive":true`) },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "close", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"closed":true}`), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActInboxClosed, "Drop", "", nil)},
	},
	{
		Name:  "an inbox reopened",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			rowShare(t, x, "id", "Drop", `"receive":true`)
			must(t, "close", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"closed":true}`), 200)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "reopen", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"closed":false}`), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActInboxReopened, "Drop", "", nil)},
	},
	{
		Name:  "three shares' links turned off in one batch: three entries",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			for _, n := range []string{"One", "Two", "Three"} {
				rowShare(t, x, n, n, "")
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "batch", x.alice(t, "POST", "/api/shares/edit",
				`{"ids":["`+x.vals["One"]+`","`+x.vals["Two"]+`","`+x.vals["Three"]+`"],"linksOff":true}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActLinksOff, "One", "", nil),
			aliceChanged(auditlog.ActLinksOff, "Two", "", nil),
			aliceChanged(auditlog.ActLinksOff, "Three", "", nil),
		},
	},
	{
		Name:  "three shares deleted in one batch: three entries",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			for _, n := range []string{"One", "Two", "Three"} {
				rowShare(t, x, n, n, "")
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "batch", x.alice(t, "POST", "/api/shares/delete",
				`{"ids":["`+x.vals["One"]+`","`+x.vals["Two"]+`","`+x.vals["Three"]+`"]}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActShareDeleted, "One", "", nil),
			aliceChanged(auditlog.ActShareDeleted, "Two", "", nil),
			aliceChanged(auditlog.ActShareDeleted, "Three", "", nil),
		},
	},
	{
		Name:  "a file added",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) { rowShare(t, x, "id", "Report", "") },
		Do:    func(t *testing.T, x *rowFix) { putFile(t, x, x.vals["id"], "a.txt", "alpha", "session-a") },
		Want:  []entryWant{aliceChanged(auditlog.ActFileAdded, "Report", "a.txt", nil)},
	},
	{
		Name:  "a file replaced",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do:    func(t *testing.T, x *rowFix) { putFile(t, x, x.vals["id"], "a.txt", "alpha two", "session-b") },
		Want:  []entryWant{aliceChanged(auditlog.ActFileReplaced, "Report", "a.txt", nil)},
	},
	{
		Name:  "a replace-all upload: every other file removed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			reportShare(t, x)
			putFile(t, x, x.vals["id"], "b.txt", "bravo", "session-b")
		},
		Do: func(t *testing.T, x *rowFix) { putReplacing(t, x, x.vals["id"], "c.txt", "replaceAll=1", "charlie") },
		Want: []entryWant{
			aliceChanged(auditlog.ActFileRemoved, "Report", "a.txt", nil),
			aliceChanged(auditlog.ActFileRemoved, "Report", "b.txt", nil),
			aliceChanged(auditlog.ActFileReplaced, "Report", "c.txt", nil),
		},
	},
	{
		Name:  "a replace-all upload over a share named for its one file: the share renamed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			rowShare(t, x, "id", "a.txt", "")
			putFile(t, x, x.vals["id"], "a.txt", "alpha", "session-a")
		},
		Do: func(t *testing.T, x *rowFix) { putReplacing(t, x, x.vals["id"], "b.txt", "replaceAll=1", "bravo") },
		Want: []entryWant{
			aliceChanged(auditlog.ActFileRemoved, "a.txt", "a.txt", nil),
			aliceChanged(auditlog.ActShareRenamed, "a.txt", "", field("name", "a.txt", "b.txt")),
			aliceChanged(auditlog.ActFileReplaced, "a.txt", "b.txt", nil),
		},
	},
	{
		Name:  "a replaces upload at another path: the old path removed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			reportShare(t, x)
			putFile(t, x, x.vals["id"], "b.txt", "bravo", "session-b")
		},
		Do: func(t *testing.T, x *rowFix) {
			putReplacing(t, x, x.vals["id"], "a2.txt", "replaces=a.txt", "alpha two")
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActFileRemoved, "Report", "a.txt", nil),
			aliceChanged(auditlog.ActFileReplaced, "Report", "a2.txt", nil),
		},
	},
	{
		Name:  "a text share's text replaced",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			rowShare(t, x, "id", "Note", `"text":true,"files":[{"path":"note.txt","size":3}]`)
			putFile(t, x, x.vals["id"], "note.txt", "one", "session-a")
		},
		Do:   func(t *testing.T, x *rowFix) { putFile(t, x, x.vals["id"], "note.txt", "two!", "session-b") },
		Want: []entryWant{aliceChanged(auditlog.ActFileReplaced, "Note", "note.txt", nil)},
	},
	{
		Name:  "files added in a batch",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			body := tarOf(t, map[string]string{"b.txt": "bravo", "a.txt": "alpha 2"}, []string{"b.txt", "a.txt"})
			must(t, "batch", postBatch(t, x.f.h, x.vals["id"], x.f.aliceDevice, body, ""), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActFileAdded, "Report", "b.txt", nil),
			aliceChanged(auditlog.ActFileReplaced, "Report", "a.txt", nil),
		},
	},
	{
		Name:  "a publish: one file new, one replaced, one deleted",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			reportShare(t, x)
			putFile(t, x, x.vals["id"], "old.txt", "old", "session-o")
			rec := x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/publishes", `{}`)
			must(t, "open", rec, 201)
			var out struct {
				ID string `json:"publish"`
			}
			unmarshal(t, rec, &out)
			x.vals["pid"] = out.ID
			for _, f := range [][2]string{{"a.txt", "alpha 3"}, {"c.txt", "charlie"}} {
				r := httptest.NewRequest("PUT", "/api/shares/"+x.vals["id"]+"/files/"+f[0]+"?publish="+out.ID, strings.NewReader(f[1]))
				r.Header.Set("Authorization", "Bearer "+x.f.aliceDevice)
				r.Header.Set("Upload-Range", "0-"+strconv.Itoa(len(f[1])))
				r.Header.Set("Upload-Total", strconv.Itoa(len(f[1])))
				r.Header.Set("Upload-Session", "publish-"+f[0])
				rec := httptest.NewRecorder()
				x.f.h.ServeHTTP(rec, r)
				if rec.Code != 200 && rec.Code != 201 {
					t.Fatalf("stage %s = %d %s", f[0], rec.Code, rec.Body)
				}
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "commit", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/publishes/"+x.vals["pid"]+"/commit",
				`{"files":["a.txt","c.txt"],"delete":["old.txt"]}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActFileReplaced, "Report", "a.txt", nil),
			aliceChanged(auditlog.ActFileAdded, "Report", "c.txt", nil),
			aliceChanged(auditlog.ActFileRemoved, "Report", "old.txt", nil),
		},
	},
	{
		Name:  "a file removed",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "delete", x.alice(t, "DELETE", "/api/shares/"+x.vals["id"]+"/files/a.txt", ""), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActFileRemoved, "Report", "a.txt", nil)},
	},
	{
		Name:  "a file moved: the path it had",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "move", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/move", `{"from":"a.txt","to":"docs/a.txt"}`), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActFileMoved, "Report", "a.txt", field("path", "a.txt", "docs/a.txt"))},
	},
	{
		Name:  "a folder made and removed",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "folder", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/folders", `{"path":"docs"}`), 200)
			must(t, "remove", x.alice(t, "DELETE", "/api/shares/"+x.vals["id"]+"/folders/docs", ""), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActFileAdded, "Report", "docs", nil),
			aliceChanged(auditlog.ActFileRemoved, "Report", "docs", nil),
		},
	},
	{
		Name:  "a share's owner changed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			shareBob(t, x)
			rowShare(t, x, "id", "Report", "")
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "owner", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/owner", `{"username":"bob"}`), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActOwnerChanged, "Report", "", field("owner", "alice", "bob"))},
	},
	{
		Name:  "a person and a group granted",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			shareBob(t, x)
			newGroup(t, x, "Design", "alice", "bob")
			rowShare(t, x, "id", "Report", "")
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "add", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/people",
				`{"people":[{"kind":"user","name":"bob","add":true},{"kind":"group","name":"`+x.vals["group"]+`","edit":true,"add":true,"share":true}],"notify":false}`), 200)
		},
		Want: []entryWant{
			{Kind: auditlog.KindUser, Actor: "alice", Action: auditlog.ActGrantAdded, Result: "ok", Target: "bob", Share: "Report",
				Detail: auditlog.GrantChanged{Kind: "person", Level: "add"}},
			{Kind: auditlog.KindUser, Actor: "alice", Action: auditlog.ActGrantAdded, Result: "ok", Target: "Design", Share: "Report",
				Detail: auditlog.GrantChanged{Kind: "group", Level: "edit", Others: true}},
		},
	},
	{
		Name:  "a grant changed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			shareBob(t, x)
			rowShare(t, x, "id", "Report", "")
			must(t, "add", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/people", `{"people":[{"kind":"user","name":"bob"}],"notify":false}`), 200)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "change", x.alice(t, "PATCH", "/api/shares/"+x.vals["id"]+"/people/user/bob", `{"add":true,"edit":true}`), 200)
		},
		Want: []entryWant{{Kind: auditlog.KindUser, Actor: "alice", Action: auditlog.ActGrantChanged, Result: "ok", Target: "bob",
			Share: "Report", Detail: auditlog.GrantChanged{Kind: "person", Level: "edit"}}},
	},
	{
		Name:  "a grant removed",
		Group: auditlog.GroupShare,
		Setup: func(t *testing.T, x *rowFix) {
			shareBob(t, x)
			newGroup(t, x, "Design", "alice", "bob")
			rowShare(t, x, "id", "Report", "")
			must(t, "add", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/people",
				`{"people":[{"kind":"group","name":"`+x.vals["group"]+`"}],"notify":false}`), 200)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "remove", x.alice(t, "DELETE", "/api/shares/"+x.vals["id"]+"/people/group/"+x.vals["group"], ""), 204)
		},
		Want: []entryWant{{Kind: auditlog.KindUser, Actor: "alice", Action: auditlog.ActGrantRemoved, Result: "ok", Target: "Design",
			Share: "Report", Detail: auditlog.GrantChanged{Kind: "group", Level: "view"}}},
	},
	{
		Name:  "a file link minted once, and stopped",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			slug := fileSlug(t, x, x.vals["id"], "a.txt")
			for range 2 {
				must(t, "mint", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/file-links", `{"slugs":["`+slug+`"]}`), 200)
			}
			for range 2 {
				must(t, "stop", x.alice(t, "DELETE", "/api/shares/"+x.vals["id"]+"/file-links/"+slug, ""), 204)
			}
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActFileLinkMinted, "Report", "a.txt", nil),
			aliceChanged(auditlog.ActFileLinkRevoked, "Report", "a.txt", nil),
		},
	},
	{
		Name:  "a share duplicated",
		Group: auditlog.GroupShare,
		Setup: reportShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "duplicate", x.alice(t, "POST", "/api/shares/"+x.vals["id"]+"/duplicate", `{"name":"Report copy"}`), 201)
		},
		Want: []entryWant{aliceChanged(auditlog.ActShareDuplicated, "Report copy", "", field("from", "", "Report"))},
	},
	{
		Name:  "a live share started",
		Group: auditlog.GroupShare,
		Do:    liveShare,
		Want:  []entryWant{aliceChanged(auditlog.ActShareCreated, "Live", "", auditlog.ShareMade{Kind: "live", Links: true})},
	},
	{
		Name:  "a live share renamed, a file added and its password set",
		Group: auditlog.GroupShare,
		Setup: liveShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "patch", x.alice(t, "PATCH", "/api/live-share/"+x.vals["live"],
				`{"name":"Live 2","password":"MARK-live-pw","addFiles":[{"path":"b.txt","size":3,"mtime":"2026-01-02T03:04:05Z"}]}`), 200)
		},
		Want: []entryWant{
			aliceChanged(auditlog.ActShareRenamed, "Live", "", field("name", "Live", "Live 2")),
			aliceChanged(auditlog.ActPasswordSet, "Live 2", "", nil),
			aliceChanged(auditlog.ActFileAdded, "Live 2", "b.txt", nil),
		},
	},
	{
		Name:  "a live share stopped",
		Group: auditlog.GroupShare,
		Setup: liveShare,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "stop", x.alice(t, "DELETE", "/api/live-share/"+x.vals["live"], ""), 200)
		},
		Want: []entryWant{aliceChanged(auditlog.ActShareDeleted, "Live", "", nil)},
	},
}

// directoryRows is every action of the spec's Directory list, each driven by
// the pass that makes it: against the fake Slack, or a push to the SCIM
// endpoint of a Microsoft login whose directory is active.
var directoryRows = []auditRow{
	{
		Name:  "the recheck finds a member gone",
		Group: auditlog.GroupDirectory,
		Setup: aliceSlack,
		Do: func(t *testing.T, x *rowFix) {
			gone := anna
			gone.Deleted = true
			x.fake.AddUser(gone)
			x.f.hd.recheckDue(context.Background(), time.Now())
		},
		Want: []entryWant{directoryDid(auditlog.ActMemberLeft, "alice", auditlog.MemberChange{By: "recheck"})},
	},
	{
		Name:  "the recheck finds a member back",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) {
			aliceSlack(t, x)
			if err := x.f.db.RecordCheck(x.id, anna.ID, "deactivated", false, time.Now().Add(-48*time.Hour)); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			x.f.hd.recheckDue(context.Background(), time.Now())
		},
		Want: []entryWant{directoryDid(auditlog.ActMemberReturned, "alice", auditlog.MemberChange{By: "recheck"})},
	},
	{
		Name:  "the daily sync finds one member gone and one back",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) {
			x.f.hd.logins.clock = slacktest.NewClock(time.Now())
			aliceSlack(t, x)
			slackOnly(t, x, "carol", bob.ID)
			if err := x.f.db.RecordCheck(x.id, bob.ID, "deactivated", false, time.Now().Add(-48*time.Hour)); err != nil {
				t.Fatal(err)
			}
			gone := anna
			gone.Deleted = true
			x.fake.AddUser(gone)
		},
		Do: func(t *testing.T, x *rowFix) { x.sync(t, time.Now()) },
		Want: []entryWant{
			directoryDid(auditlog.ActMemberLeft, "alice", auditlog.MemberChange{By: "sync"}),
			directoryDid(auditlog.ActMemberReturned, "carol", auditlog.MemberChange{By: "sync"}),
		},
	},
	{
		Name:  "a group pass syncs a followed group",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) {
			followEng(t, x)
			if err := x.f.db.FollowUserGroup(x.vals["group"], x.id, "T1/S1", "@eng"); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) { x.f.hd.groupPass(context.Background(), time.Now()) },
		Want: []entryWant{directoryDid(auditlog.ActGroupSynced, "Eng",
			auditlog.GroupSynced{Added: 2, Removed: 0, Names: []string{"alice", "carol"}})},
	},
	{
		Name:  "an admin's sync now",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) {
			followEng(t, x)
			if err := x.f.db.FollowUserGroup(x.vals["group"], x.id, "T1/S1", "@eng"); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "sync", x.admin(t, "POST", "/api/groups/"+x.vals["group"]+"/sync", ""), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActGroupSynced, "Eng", auditlog.GroupSynced{Added: 2, Removed: 0, Names: []string{"alice", "carol"}})},
	},
	{
		Name:  "a company sign-in creates the account",
		Group: auditlog.GroupDirectory,
		Setup: pickBob,
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.signIn(t, bob.ID, false)
			landsOn(t, rec, "/app/")
		},
		Want: []entryWant{{Kind: auditlog.KindSystem, Action: auditlog.ActAccountProvisioned, Result: "ok", Target: "bob-jones"}},
	},
	{
		Name:  "a SCIM activation signs a leaver out and makes an account",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) {
			scimPushed(t, x)
			s := scimAdminOf(x)
			s.member(t, "gone", "s-gone", "Gone")
			s.push(t, "new@acme.example", "s-new", "New Person")
			s.matched(t)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "activate", x.admin(t, "POST", directoryPath(x.vals["scim"]), withStepUpIn(t, `{"active":true,"signOut":1}`)), 200)
		},
		Want: []entryWant{
			{Kind: auditlog.KindDirectory, Actor: providerLabel, Action: auditlog.ActMemberLeft, Result: "ok", Target: "gone",
				Detail: auditlog.MemberChange{By: "scim"}},
			{Kind: auditlog.KindDirectory, Actor: providerLabel, Action: auditlog.ActAccountProvisioned, Result: "ok", Target: "new-person"},
		},
	},
	{
		Name:  "a SCIM conflict resolved as another person makes their account",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) { scimConflicted(t, x, "Eve") },
		Do: func(t *testing.T, x *rowFix) {
			must(t, "resolve", x.admin(t, "POST", scimResolvePath(x), withStepUpIn(t, `{"samePerson":false}`)), 200)
		},
		Want: []entryWant{adminDid(auditlog.ActAccountProvisioned, "eve-2", nil)},
	},
	{
		Name:  "a SCIM push creates the account",
		Group: auditlog.GroupDirectory,
		Setup: scimLogin,
		Do: func(t *testing.T, x *rowFix) {
			wantSCIM(t, "create", scimOf(x).req(t, "POST", "/scim/v2/Users", userBody("dana@example.com", "s-dana", "Dana Scully", true)), 201)
		},
		Want: []entryWant{scimDid(auditlog.ActAccountProvisioned, "dana-scully", nil)},
	},
	{
		Name:  "a SCIM push deactivates a member",
		Group: auditlog.GroupDirectory,
		Setup: scimMember,
		Do: func(t *testing.T, x *rowFix) {
			wantSCIM(t, "deactivate", scimOf(x).req(t, "PATCH", "/scim/v2/Users/"+x.vals["user"], patchBody("replace", "active", false)), 200)
		},
		Want: []entryWant{scimDid(auditlog.ActMemberLeft, "dana", auditlog.MemberChange{By: "scim"})},
	},
	{
		Name:  "a SCIM push deletes a member",
		Group: auditlog.GroupDirectory,
		Setup: scimMember,
		Do: func(t *testing.T, x *rowFix) {
			scimOf(x).req(t, "DELETE", "/scim/v2/Users/"+x.vals["user"], "")
			if rec := scimOf(x).req(t, "GET", "/scim/v2/Users/"+x.vals["user"], ""); rec.Code != 404 {
				t.Fatalf("after the delete: %d %s", rec.Code, rec.Body)
			}
		},
		Want: []entryWant{scimDid(auditlog.ActMemberLeft, "dana", auditlog.MemberChange{By: "scim"})},
	},
	{
		Name:  "a SCIM push reactivates a member",
		Group: auditlog.GroupDirectory,
		Setup: func(t *testing.T, x *rowFix) {
			scimMember(t, x)
			wantSCIM(t, "deactivate", scimOf(x).req(t, "PATCH", "/scim/v2/Users/"+x.vals["user"], patchBody("replace", "active", false)), 200)
		},
		Do: func(t *testing.T, x *rowFix) {
			wantSCIM(t, "reactivate", scimOf(x).req(t, "PATCH", "/scim/v2/Users/"+x.vals["user"], patchBody("replace", "active", true)), 200)
		},
		Want: []entryWant{scimDid(auditlog.ActMemberReturned, "dana", auditlog.MemberChange{By: "scim"})},
	},
	{
		Name:  "a SCIM push creates a group with a member: the group",
		Group: auditlog.GroupAdmin,
		Setup: scimMember,
		Do:    scimDesign,
		Want:  []entryWant{scimDid(auditlog.ActGroupCreated, "Design", nil)},
	},
	{
		Name:  "a SCIM push creates a group with a member: its members",
		Group: auditlog.GroupDirectory,
		Setup: scimMember,
		Do:    scimDesign,
		Want:  []entryWant{scimDid(auditlog.ActGroupSynced, "Design", auditlog.GroupSynced{Added: 1, Names: []string{"dana"}})},
	},
	{
		Name:  "a SCIM push renames a group",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			scimMember(t, x)
			scimDesign(t, x)
		},
		Do: func(t *testing.T, x *rowFix) {
			wantSCIM(t, "rename", scimOf(x).req(t, "PATCH", "/scim/v2/Groups/"+x.vals["group"], patchBody("replace", "displayName", "Design Team")), 200)
		},
		Want: []entryWant{scimDid(auditlog.ActGroupRenamed, "Design", field("name", "Design", "Design Team"))},
	},
	{
		Name:  "a SCIM push deletes a group",
		Group: auditlog.GroupAdmin,
		Setup: func(t *testing.T, x *rowFix) {
			scimMember(t, x)
			scimDesign(t, x)
		},
		Do: func(t *testing.T, x *rowFix) {
			if rec := scimOf(x).req(t, "DELETE", "/scim/v2/Groups/"+x.vals["group"], ""); rec.Code != 204 {
				t.Fatalf("delete: %d %s", rec.Code, rec.Body)
			}
		},
		Want: []entryWant{scimDid(auditlog.ActGroupDeleted, "Design", nil)},
	},
}

// scimReady replaces the row's login with readySCIMLogin's holding a SCIM
// token, its directory connecting, the seeded administrator pushed and the
// directory's match step passed; the login's id is in vals["scim"] and the
// token in vals["secret"].
func scimReady(t *testing.T, x *rowFix) {
	t.Helper()
	scimPushed(t, x)
	if err := x.f.db.SetSCIMMatchDone(x.vals["scim"]); err != nil {
		t.Fatal(err)
	}
}

// scimPushed is scimReady with the directory's match step owed.
func scimPushed(t *testing.T, x *rowFix) {
	t.Helper()
	id := readySCIMLogin(t, x.f)
	tok := newSCIMToken(t)
	if err := x.f.db.SetSCIMToken(id, scimTokenHash(tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	x.vals["scim"], x.vals["secret"] = id, tok
	scimAdminOf(x).push(t, "boss@acme.example", scimAdminSubject, "Boss")
}

// scimActivated is scimReady with the directory activated.
func scimActivated(t *testing.T, x *rowFix) {
	t.Helper()
	scimReady(t, x)
	if _, err := x.f.db.ActivateSCIM(x.vals["scim"], metadb.DefaultAdminName, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// scimConflicted is scimActivated with the account of display, in lower
// case, bound at its own subject and pushed, its pushed externalId then
// moved, which puts the row (its id in vals["user"]) in conflict.
func scimConflicted(t *testing.T, x *rowFix, display string) {
	t.Helper()
	scimActivated(t, x)
	s, name := scimAdminOf(x), strings.ToLower(display)
	s.bound(t, name, "s-"+name, display)
	u := s.push(t, name+"@acme.example", "s-"+name, display)
	s.conflict(t, u, "s-"+name+"-2")
	x.vals["user"] = u.ID
}

// scimAdminOf is the administrator's SCIM fixture over scimReady's login.
func scimAdminOf(x *rowFix) *scimAdminFix { return &scimAdminFix{f: x.f, id: x.vals["scim"]} }

// scimResolvePath is the resolve route of scimConflicted's row.
func scimResolvePath(x *rowFix) string {
	return providerPath(x.vals["scim"], "/scim-people/"+x.vals["user"]+"/resolve")
}

// scimDid is an entry the SCIM endpoint of scimLogin's login writes.
func scimDid(action, target string, d auditlog.Detail) entryWant {
	return entryWant{Kind: auditlog.KindDirectory, Actor: "Microsoft Entra ID", Action: action, Result: "ok", Target: target, Detail: d}
}

// scimLogin replaces the row's Slack login with a Microsoft login whose
// directory is active, keeping its id in vals["scim"] and its SCIM token
// in vals["secret"], which no file may hold.
func scimLogin(t *testing.T, x *rowFix) {
	t.Helper()
	if err := x.f.db.DeleteLoginProvider(x.id); err != nil {
		t.Fatal(err)
	}
	s := scimFixOn(t, x.f.h, x.f.hd, x.f.db, x.f.host())
	s.active(t)
	x.vals["scim"] = s.id
	x.vals["secret"] = s.token
}

// scimMember is scimLogin with the account dana pushed, holding no sign-in;
// its SCIM id is in vals["user"].
func scimMember(t *testing.T, x *rowFix) {
	t.Helper()
	scimLogin(t, x)
	x.vals["user"] = scimOf(x).create(t, "dana@example.com", "s-dana")
}

// scimDesign pushes the group Design holding vals["user"], its SCIM id in
// vals["group"].
func scimDesign(t *testing.T, x *rowFix) {
	t.Helper()
	body := wantSCIM(t, "a group", scimOf(x).req(t, "POST", "/scim/v2/Groups", groupBody("Design", x.vals["user"])), 201)
	x.vals["group"], _ = body["id"].(string)
}

// scimOf is the SCIM fixture of scimLogin's login, through the row's
// handler as it is now.
func scimOf(x *rowFix) *scimFix {
	return &scimFix{h: x.f.h, hd: x.f.hd, db: x.f.db, host: x.f.host(), id: x.vals["scim"], token: x.vals["secret"]}
}

// runRows runs each row of rows with the log on, judging its entries, and
// fails when an entry holds a mark (MARK-) a row sends as a secret.
func runRows(t *testing.T, rows []auditRow) {
	t.Helper()
	for _, r := range rows {
		t.Run(r.Name, func(t *testing.T) {
			x := runRow(t, r, true)
			got := x.entries()
			wantEntries(t, r.groupOf(), got, r.Want)
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "MARK-") {
				t.Errorf("an entry holds a secret: %s", b)
			}
		})
	}
}

func TestAdminEntries(t *testing.T) {
	t.Parallel()
	runRows(t, adminRows)
}
func TestShareEntries(t *testing.T) {
	t.Parallel()
	runRows(t, shareRows)
}
func TestDirectoryEntries(t *testing.T) {
	t.Parallel()
	runRows(t, directoryRows)
}

// With the log off, no row builds an entry.
func TestAdminShareDirectoryRowsBuildNothingWhenOff(t *testing.T) {
	t.Parallel()
	for _, rows := range [][]auditRow{adminRows, shareRows, directoryRows} {
		for _, r := range rows {
			t.Run(r.Name, func(t *testing.T) {
				x := newRowFix(t, false)
				built := 0
				x.f.hd.auditBuilt = func() { built++ }
				if r.Setup != nil {
					r.Setup(t, x)
				}
				r.Do(t, x)
				if built != 0 || len(x.entries()) != 0 {
					t.Errorf("%d entries built, %d handed to the log, with the log off", built, len(x.entries()))
				}
			})
		}
	}
}

// A group synced keeps GroupSyncedNamesMax of its names, and its counts in
// full.
func TestAGroupSyncedKeepsFiftyNames(t *testing.T) {
	t.Parallel()
	x := newRowFix(t, true)
	var added []string
	for i := range 80 {
		added = append(added, "person-"+strconv.Itoa(i))
	}
	x.f.hd.auditGroupSynced(nil, metadb.Group{Name: "Everyone else"}, groupSync{out: groupSyncOut{Added: added, Removed: []string{"gone"}}})
	got := x.entries()
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	d, ok := got[0].Detail.(auditlog.GroupSynced)
	if !ok || d.Added != 80 || d.Removed != 1 || len(d.Names) != auditlog.GroupSyncedNamesMax || d.Names[0] != "person-0" {
		t.Fatalf("detail = %+v", got[0].Detail)
	}
}

// A settings change sent with a marked password and code writes one entry
// per changed field, and neither mark reaches the log's file.
func TestASettingsChangeNeverRecordsTheStepUp(t *testing.T) {
	t.Parallel()
	x := newRowFix(t, true)
	const password = "MARK-pw-Correct-Horse-9"
	if _, _, err := x.f.db.CreateUser("marker", password, metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	secret, err := x.f.db.StartTOTP("marker")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	otp, err := totp.Code(secret, totp.StepAt(now))
	if err != nil {
		t.Fatal(err)
	}
	codes, err := x.f.db.ConfirmTOTP("marker", otp, now)
	if err != nil || len(codes) == 0 {
		t.Fatalf("enrolment: %v %v", codes, err)
	}
	tok, err := x.f.db.MintToken("marker", "test")
	if err != nil {
		t.Fatal(err)
	}
	code := codes[0]
	x.next()
	must(t, "settings", x.app(t, "PATCH", "/api/server/settings", tok,
		`{"desktopSignIn":false,"codeSignIn":true,"whoSeesWhom":"everyone","currentPassword":"`+password+`","totp":"`+code+`"}`, ""), 200)
	var admin []auditlog.Entry
	for _, e := range x.entries() {
		if auditlog.Group(e.Action) == auditlog.GroupAdmin {
			admin = append(admin, e)
		}
	}
	if len(admin) != 3 {
		t.Fatalf("entries = %+v, want three", admin)
	}
	x.f.hd.auditLog.Close()
	for _, side := range []string{"", "-wal"} {
		b, err := os.ReadFile(filepath.Join(x.f.dir, auditlog.FileName+side))
		if err != nil && side == "" {
			t.Fatal(err)
		}
		for _, mark := range []string{password, code, "MARK-"} {
			if bytes.Contains(b, []byte(mark)) {
				t.Errorf("%s%s holds %q", auditlog.FileName, side, mark)
			}
		}
	}
}

// A change its handler refuses with a 4xx writes no entry.
func TestAFailedChangeWritesNothing(t *testing.T) {
	t.Parallel()
	x := newRowFix(t, true)
	rowShare(t, x, "id", "Report", "")
	newGroup(t, x, "Design")
	x.next()
	for _, c := range []struct {
		what   string
		rec    func() *httptest.ResponseRecorder
		status int
	}{
		{"an account with no name", func() *httptest.ResponseRecorder {
			return x.admin(t, "POST", "/api/users", `{"password":"`+rowNewPassword+`","quotaBytes":0}`)
		}, 400},
		{"a setting that is no mode", func() *httptest.ResponseRecorder {
			return x.admin(t, "PATCH", "/api/server/settings", `{"whoSeesWhom":"MARK-nobody-knows"}`)
		}, 400},
		{"a share renamed to nothing", func() *httptest.ResponseRecorder {
			return x.alice(t, "PATCH", "/api/shares/"+x.vals["id"], `{"name":""}`)
		}, 400},
		{"a group renamed to nothing", func() *httptest.ResponseRecorder {
			return x.admin(t, "PATCH", "/api/groups/"+x.vals["group"], `{"name":""}`)
		}, 400},
		{"an identity that is not there", func() *httptest.ResponseRecorder {
			return x.admin(t, "DELETE", "/api/users/alice/identities/"+x.id, "")
		}, 404},
		{"a login's negative quota", func() *httptest.ResponseRecorder {
			return x.admin(t, "PATCH", providerPath(x.id, ""), `{"defaultQuotaBytes":-1}`)
		}, 400},
		{"a pick that is not there", func() *httptest.ResponseRecorder {
			return x.admin(t, "POST", providerPath(x.id, "/picks/U404/message"), "")
		}, 404},
	} {
		if rec := c.rec(); rec.Code != c.status {
			t.Fatalf("%s = %d %s, want %d", c.what, rec.Code, rec.Body, c.status)
		}
		if got := x.entries(); len(got) != 0 {
			t.Errorf("%s wrote %+v", c.what, got)
		}
		x.next()
	}
}

// A linked share's sources added and removed are entries of the owner's,
// each naming the source.
func TestSourceEntries(t *testing.T) {
	t.Parallel()
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendWithRoots(t, roots)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	h := hd.routes()
	var got []auditlog.Entry
	hd.auditAppended = func(e auditlog.Entry) { got = append(got, e) }
	auditOn(t, hd)
	id := linkedShare(t, b, "photo/2024")
	got = nil
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"sources":["photo"]}`); rec.Code != 200 {
		t.Fatalf("sources = %d %s", rec.Code, rec.Body)
	}
	wantEntries(t, auditlog.GroupShare, got, []entryWant{
		{Kind: auditlog.KindUser, Actor: metadb.DefaultAdminName, Action: auditlog.ActSourceAdded, Result: "ok", Share: "trip",
			Detail: field("source", "", "photo")},
		{Kind: auditlog.KindUser, Actor: metadb.DefaultAdminName, Action: auditlog.ActSourceRemoved, Result: "ok", Share: "trip",
			Detail: field("source", "photo/2024", "")},
	})
}

// Hiding and showing an entry of a linked share's source are entries of the
// owner's, each naming the path, and a hide or show that changes nothing
// writes none.
func TestLinkedFilterEntries(t *testing.T) {
	t.Parallel()
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendWithRoots(t, roots)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	h := hd.routes()
	var got []auditlog.Entry
	hd.auditAppended = func(e auditlog.Entry) { got = append(got, e) }
	auditOn(t, hd)
	id := linkedShare(t, b, "photo/2024")
	patch := func(body string) {
		t.Helper()
		got = nil
		if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, body); rec.Code != 200 {
			t.Fatalf("%s = %d %s", body, rec.Code, rec.Body)
		}
	}
	patch(`{"linked":{"photo/2024":{"hide":["a.jpg"]}}}`)
	wantEntries(t, auditlog.GroupShare, got, []entryWant{
		{Kind: auditlog.KindUser, Actor: metadb.DefaultAdminName, Action: auditlog.ActLinkedHidden, Result: "ok", Share: "trip",
			Detail: field("path", "", "photo/2024/a.jpg")},
	})
	patch(`{"linked":{"photo/2024":{"hide":["a.jpg"]}}}`)
	wantEntries(t, auditlog.GroupShare, got, nil)
	patch(`{"linked":{"photo/2024":{"show":["a.jpg","b.jpg"]}}}`)
	wantEntries(t, auditlog.GroupShare, got, []entryWant{
		{Kind: auditlog.KindUser, Actor: metadb.DefaultAdminName, Action: auditlog.ActLinkedShown, Result: "ok", Share: "trip",
			Detail: field("path", "photo/2024/a.jpg", "")},
	})
}
