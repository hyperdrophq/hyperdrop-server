package auditlog

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// everyAction is every action constant entry.go declares, by name and value.
// TestEveryActionHasAGroup also reads entry.go and fails when a constant is
// missing here, so a new action cannot skip the checks below.
var everyAction = map[string]string{
	"ActSignIn":               ActSignIn,
	"ActSignInRefused":        ActSignInRefused,
	"ActStepUpRefused":        ActStepUpRefused,
	"ActSignOut":              ActSignOut,
	"ActDeviceRevoked":        ActDeviceRevoked,
	"ActPasswordChanged":      ActPasswordChanged,
	"ActPasswordReset":        ActPasswordReset,
	"ActTwoFactorOn":          ActTwoFactorOn,
	"ActTwoFactorOff":         ActTwoFactorOff,
	"ActTwoFactorReset":       ActTwoFactorReset,
	"ActRecoveryCodeUsed":     ActRecoveryCodeUsed,
	"ActElevation":            ActElevation,
	"ActTwoFactorReplaced":    ActTwoFactorReplaced,
	"ActRecoveryCodesRenewed": ActRecoveryCodesRenewed,
	"ActAuditGap":             ActAuditGap,

	"ActUserCreated":               ActUserCreated,
	"ActUserEdited":                ActUserEdited,
	"ActUserDeleted":               ActUserDeleted,
	"ActRoleChanged":               ActRoleChanged,
	"ActSignInOff":                 ActSignInOff,
	"ActSignInOn":                  ActSignInOn,
	"ActGroupCreated":              ActGroupCreated,
	"ActGroupRenamed":              ActGroupRenamed,
	"ActGroupDeleted":              ActGroupDeleted,
	"ActGroupMemberAdded":          ActGroupMemberAdded,
	"ActGroupMemberRemoved":        ActGroupMemberRemoved,
	"ActGroupFollows":              ActGroupFollows,
	"ActLoginCreated":              ActLoginCreated,
	"ActLoginCredentials":          ActLoginCredentials,
	"ActLoginEnabled":              ActLoginEnabled,
	"ActLoginDisabled":             ActLoginDisabled,
	"ActLoginDeleted":              ActLoginDeleted,
	"ActLoginSetting":              ActLoginSetting,
	"ActIdentityLinked":            ActIdentityLinked,
	"ActIdentityUnlinked":          ActIdentityUnlinked,
	"ActSettingChanged":            ActSettingChanged,
	"ActSharingPaused":             ActSharingPaused,
	"ActSharingResumed":            ActSharingResumed,
	"ActDomainChanged":             ActDomainChanged,
	"ActServerUpdated":             ActServerUpdated,
	"ActSourceRootsChanged":        ActSourceRootsChanged,
	"ActAuditOn":                   ActAuditOn,
	"ActAuditOff":                  ActAuditOff,
	"ActAuditRetention":            ActAuditRetention,
	"ActAuditExported":             ActAuditExported,
	"ActLoginCredentialsAdopted":   ActLoginCredentialsAdopted,
	"ActLoginCredentialsDiscarded": ActLoginCredentialsDiscarded,
	"ActLoginTested":               ActLoginTested,
	"ActLoginSetupLink":            ActLoginSetupLink,
	"ActLoginPickAdded":            ActLoginPickAdded,
	"ActLoginPickRemoved":          ActLoginPickRemoved,
	"ActLoginPickMessaged":         ActLoginPickMessaged,
	"ActLoginUnlocked":             ActLoginUnlocked,
	"ActLoginLocked":               ActLoginLocked,
	"ActCompanySignOutAll":         ActCompanySignOutAll,
	"ActSCIMTokenMinted":           ActSCIMTokenMinted,
	"ActSCIMTokenRevoked":          ActSCIMTokenRevoked,

	"ActMemberLeft":         ActMemberLeft,
	"ActMemberReturned":     ActMemberReturned,
	"ActAccountProvisioned": ActAccountProvisioned,
	"ActGroupSynced":        ActGroupSynced,

	"ActShareCreated":    ActShareCreated,
	"ActShareDeleted":    ActShareDeleted,
	"ActShareRenamed":    ActShareRenamed,
	"ActLinksOn":         ActLinksOn,
	"ActLinksOff":        ActLinksOff,
	"ActPasswordSet":     ActPasswordSet,
	"ActPasswordCleared": ActPasswordCleared,
	"ActExpirySet":       ActExpirySet,
	"ActOpensChanged":    ActOpensChanged,
	"ActFileAdded":       ActFileAdded,
	"ActFileReplaced":    ActFileReplaced,
	"ActFileRemoved":     ActFileRemoved,
	"ActFileMoved":       ActFileMoved,
	"ActOwnerChanged":    ActOwnerChanged,
	"ActGrantAdded":      ActGrantAdded,
	"ActGrantChanged":    ActGrantChanged,
	"ActGrantRemoved":    ActGrantRemoved,
	"ActFileLinkMinted":  ActFileLinkMinted,
	"ActFileLinkRevoked": ActFileLinkRevoked,
	"ActInboxCreated":    ActInboxCreated,
	"ActInboxClosed":     ActInboxClosed,
	"ActInboxReopened":   ActInboxReopened,
	"ActShareDuplicated": ActShareDuplicated,
	"ActSourceAdded":     ActSourceAdded,
	"ActSourceRemoved":   ActSourceRemoved,
	"ActLinkedHidden":    ActLinkedHidden,
	"ActLinkedShown":     ActLinkedShown,

	"ActShareOpened":    ActShareOpened,
	"ActFileViewed":     ActFileViewed,
	"ActFileDownloaded": ActFileDownloaded,
	"ActZipDownloaded":  ActZipDownloaded,
	"ActPasswordPassed": ActPasswordPassed,
	"ActPasswordWrong":  ActPasswordWrong,
	"ActInboxUpload":    ActInboxUpload,
	"ActLiveRelayed":    ActLiveRelayed,
	"ActVisitsCounted":  ActVisitsCounted,
}

// declaredActions answers every constant entry.go declares whose name starts
// with Act, with its value.
func declaredActions(t *testing.T) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "entry.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "Act") || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("%s is not a string literal", name.Name)
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out[name.Name] = v
			}
		}
	}
	return out
}

func TestEveryActionHasAGroup(t *testing.T) {
	declared := declaredActions(t)
	for name, v := range declared {
		if got, ok := everyAction[name]; !ok || got != v {
			t.Errorf("%s = %q is declared in entry.go but not listed in everyAction", name, v)
		}
	}
	for name := range everyAction {
		if _, ok := declared[name]; !ok {
			t.Errorf("everyAction lists %s, which entry.go does not declare", name)
		}
	}
	seen := map[string]string{}
	var access []string
	for name, v := range everyAction {
		if prior, dup := seen[v]; dup {
			t.Errorf("%s and %s share the value %q", name, prior, v)
		}
		seen[v] = name
		if Group(v) == "" {
			t.Errorf("%s (%q) has no group", name, v)
		}
		if Access(v) {
			access = append(access, v)
		}
		if Access(v) != (Group(v) == "access") {
			t.Errorf("Access(%q) disagrees with its group %q", v, Group(v))
		}
	}
	slices.Sort(access)
	want := []string{"file-downloaded", "file-viewed", "inbox-upload", "live-relayed", "password-passed", "password-wrong", "share-opened", "visits-counted", "zip-downloaded"}
	if !slices.Equal(access, want) {
		t.Errorf("the access group is %v, want %v", access, want)
	}
	for _, v := range []string{
		ActLoginCredentialsAdopted, ActLoginCredentialsDiscarded, ActLoginTested, ActLoginSetupLink,
		ActLoginPickAdded, ActLoginPickRemoved, ActLoginPickMessaged, ActLoginUnlocked, ActLoginLocked,
		ActCompanySignOutAll, ActLoginCredentials, ActSCIMTokenMinted, ActSCIMTokenRevoked,
	} {
		if Group(v) != "admin" {
			t.Errorf("Group(%q) = %q, want admin", v, Group(v))
		}
	}
	for _, v := range []string{"", "nope", "scim-nope", "Sign-In"} {
		if Group(v) != "" || Access(v) {
			t.Errorf("Group(%q) = %q, want none", v, Group(v))
		}
	}
	for g, acts := range groupActions {
		for _, a := range acts {
			if Group(a) != g {
				t.Errorf("Group(%q) = %q, but it is listed under %q", a, Group(a), g)
			}
		}
	}
}

func TestCleanAgent(t *testing.T) {
	long := strings.Repeat("x", 300)
	if got := CleanAgent(long); got != strings.Repeat("x", AgentMax) {
		t.Errorf("a 300-byte agent came out %d bytes", len(got))
	}
	if got := CleanAgent("a\x00b\r\nc\x1b[31m"); got != "abc[31m" {
		t.Errorf("control characters kept: %q", got)
	}
	if got := CleanAgent("a\u202eb\u0085c\x7fd"); got != "abcd" {
		t.Errorf("format and C1 characters kept: %q", got)
	}
	bad := "ok\xff\xfeok"
	if got := CleanAgent(bad); !utf8.ValidString(got) || !strings.HasPrefix(got, "ok") || !strings.HasSuffix(got, "ok") {
		t.Errorf("invalid UTF-8 came out %q", got)
	}
	// 199 ASCII bytes and a three-byte rune: the rune does not fit and is
	// dropped whole.
	cut := CleanAgent(strings.Repeat("a", 199) + "€€")
	if !utf8.ValidString(cut) || len(cut) != 199 {
		t.Errorf("the cut split a rune or overran: %d bytes, valid %v", len(cut), utf8.ValidString(cut))
	}
	if CleanAgent("") != "" {
		t.Error("an empty agent is not empty")
	}
	plain := "HyperDrop/1.8.17 (macOS 26.2)"
	if CleanAgent(plain) != plain {
		t.Error("a plain agent changed")
	}
}

func TestCleanAgentDropsLineAndParagraphSeparators(t *testing.T) {
	if got := CleanAgent("a\u2028b\u2029c"); got != "abc" {
		t.Errorf("U+2028 or U+2029 kept: %q", got)
	}
}

func FuzzCleanAgent(f *testing.F) {
	for _, s := range []string{"", "Mozilla/5.0", "a\x00b\r\nc\x1b[31m", "\xff\xfe", strings.Repeat("€", 100), "a\u202eb", "a\u2028b\u2029"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := CleanAgent(s)
		if len(got) > AgentMax {
			t.Fatalf("%d bytes", len(got))
		}
		if !utf8.ValidString(got) {
			t.Fatalf("invalid UTF-8 %q", got)
		}
		for _, r := range got {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
				t.Fatalf("control character %U kept in %q", r, got)
			}
		}
		if again := CleanAgent(got); again != got {
			t.Fatalf("not stable: %q then %q", got, again)
		}
	})
}

// forbiddenExports answers the exported functions, and the exported methods
// on exported types, of the Go files in srcs whose names contain Delete,
// Update or Edit.
func forbiddenExports(t *testing.T, srcs map[string]string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var bad []string
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || !fd.Name.IsExported() {
				continue
			}
			if fd.Recv != nil {
				typ := fd.Recv.List[0].Type
				if star, ok := typ.(*ast.StarExpr); ok {
					typ = star.X
				}
				if idx, ok := typ.(*ast.IndexExpr); ok {
					typ = idx.X
				}
				id, ok := typ.(*ast.Ident)
				if !ok || !id.IsExported() {
					continue
				}
			}
			for _, word := range []string{"Delete", "Update", "Edit"} {
				if strings.Contains(fd.Name.Name, word) {
					bad = append(bad, fd.Name.Name)
				}
			}
		}
	}
	return bad
}

func packageSources(t *testing.T) map[string]string {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	srcs := map[string]string{}
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		srcs[n] = string(b)
	}
	if len(srcs) == 0 {
		t.Fatal("no source files read")
	}
	return srcs
}

func TestNoSingleDelete(t *testing.T) {
	srcs := packageSources(t)
	if bad := forbiddenExports(t, srcs); len(bad) > 0 {
		t.Errorf("the package exports %v: an entry is never edited or deleted singly", bad)
	}
	planted := map[string]string{}
	for k, v := range srcs {
		planted[k] = v
	}
	planted["store.go"] += "\nfunc (s *Store) DeleteEntry(seq int64) error { return nil }\n"
	if bad := forbiddenExports(t, planted); !slices.Equal(bad, []string{"DeleteEntry"}) {
		t.Errorf("a planted DeleteEntry was not found: %v", bad)
	}
}

// An export's detail names the filters it ran with and keeps no free text:
// the actor, the address, a share name and an undeclared action are named
// only; the time bounds, a declared action, the kind and a share id the file
// names are kept.
func TestExportedNamesItsFiltersAndKeepsNoFreeText(t *testing.T) {
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	const pasted = "https://files.example.com/f/9kQ2secretFileKey/download"
	known := func(id string) bool { return id == "Rk3mK2pR9vABCDEF" }
	for _, c := range []struct {
		what string
		f    Filter
		want Exported
	}{
		{"no filter", Filter{}, Exported{Format: "csv"}},
		{"every free text", Filter{Actor: pasted, Address: pasted, Share: pasted, Action: pasted, Outside: true, After: 9},
			Exported{Format: "csv", Filters: []string{"after", "actor", "address", "share", "action", "outside"}, After: 9}},
		{"the kept values", Filter{Share: "Rk3mK2pR9vABCDEF", Action: ActFileDownloaded, Group: GroupAccess, From: from, To: to},
			Exported{Format: "csv", Filters: []string{"share", "action", "kind", "from", "to"},
				Share: "Rk3mK2pR9vABCDEF", Action: ActFileDownloaded, Kind: GroupAccess, From: from, To: to}},
		{"an id-shaped share the file does not name", Filter{Share: "ZZZZZZZZZZZZZZZZ"},
			Exported{Format: "csv", Filters: []string{"share"}}},
	} {
		got := ExportOf(c.f, "csv", known)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "secret") {
			t.Errorf("%s: the detail holds the pasted value: %s", c.what, raw)
		}
	}
}
