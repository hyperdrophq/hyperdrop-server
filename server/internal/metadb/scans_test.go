package metadb

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/sqlscan"
)

// statements records every statement the package's tests run through the
// serving handles (queryStrings and queryPeople run the statement their
// caller wrote).
var statements = sqlscan.Record("hyperdrop/server/internal/metadb", sqlscan.Roles{Carriers: []string{"queryStrings", "queryPeople"}})

// acceptedScans is every whole-table read the package runs on purpose. A
// statement that reads a table from end to end costs more with every
// account, share or file the server holds, so each one is here with the
// reason it is right; TestMain fails on any other, and on an entry no
// statement needs any more. A statement that should not read a table whole
// gets an index, never a line here.
var acceptedScans = sqlscan.Accepted{
	Small: map[string]string{
		"login_providers": "a server holds a handful of company logins",
		"login_starts":    "capped at LoginStartsMax rows, each ended within minutes",
		"device_links":    "a link is spent or ends within minutes, and the prune removes it",
	},
	Scans: map[[2]string]string{
		// Every account, asked for as such.
		{"(*DB).Users", "users"}:                       "the unpaged accounts list reads every account, in one statement",
		{"(*DB).Users", "tokens"}:                      "the unpaged accounts list reads every account's devices, in one statement",
		{"(*DB).Users", "user_source_roots"}:           "the unpaged accounts list reads every account's roots, in one statement",
		{"(*DB).Users", "recovery_codes"}:              "the unpaged accounts list counts every account's codes, in one statement",
		{"(*DB).AccountIdentities", "user_identities"}: "the unpaged accounts list reads every account's logins",
		{"(*DB).GroupIDsByAccount", "group_members"}:   "the unpaged accounts list reads every account's groups",
		{"(*DB).UsersPage", "users"}:                   "a page counts the accounts, and a search matches any part of a name",
		{"(*DB).UsersPage", "user_identities"}:         "a search matches any part of a login's display name",
		{"(*DB).UsersSummary", "users"}:                "the People header counts over every account",
		{"(*DB).Totals", "owner_stats"}:                "the server's usage is the sum of one row an account",
		{"(*DB).Groups", "groups"}:                     "the groups list reads every group",

		// Reads that stop early.
		{"(*DB).People", "users"}:               "walks the accounts by name up to the picker's limit; a name's start can match a username or a login's display name",
		{"peopleTx", "users"}:                   "People's walk of the accounts, as the tests that cut the groups' members elsewhere run it",
		{"(*DB).People", "groups"}:              "reads the groups to put Everyone first, up to the picker's limit",
		{"(*DB).SeesAnyone", "users"}:           "stops at the first other account that can sign in",
		{"(*DB).CreateUser", "users"}:           "reads three rows at most, to tell two accounts from more",
		{"(*DB).OwedNotices", "share_notices"}:  "walks the notices by time up to its limit",
		{"(*DB).PruneChanges", "changes"}:       "walks the journal from its oldest row up to its limit",
		{"(*DB).PruneChanges", "grant_changes"}: "walks the feed from its oldest row up to its limit",
		{"(*DB).SCIMUsers", "scim_users"}:       "a directory's page starts at a row number, so the rows before it are read",

		// An administrator's switch that concerns everyone.
		{"(*DB).PauseSharing", "share_user_grants"}:      "pausing announces to everyone a share is shared with",
		{"(*DB).PauseSharing", "share_group_grants"}:     "pausing moves every shared share's generation",
		{"(*DB).PauseSharing", "group_members"}:          "pausing announces to every member of a group",
		{"(*DB).ResumeSharing", "share_user_grants"}:     "resuming announces to everyone a share is shared with",
		{"(*DB).ResumeSharing", "group_members"}:         "resuming announces to every member of a group",
		{"(*DB).SetWhoSeesWhom", "share_user_grants"}:    "the change restarts every grantee's feed",
		{"(*DB).SetWhoSeesWhom", "group_members"}:        "the change restarts every member's feed",
		{"(*DB).AnswerWhoSeesWhom", "share_user_grants"}: "the answer restarts every grantee's feed",
		{"(*DB).AnswerWhoSeesWhom", "group_members"}:     "the answer restarts every member's feed",
		{"resetGrantees", "share_user_grants"}:           "a restart of the feed names every grantee",
		{"resetGrantees", "group_members"}:               "a restart of the feed names every member",
		{"(*DB).RevokeWebSessions", "tokens"}:            "turning the web client off ends every web session",
		{"(*DB).TurnAgentsOff", "tokens"}:                "turning AI apps off ends every connection",

		{"(*DB).DeleteUser", "files"}: "on a volume whose files index BuildDeferred left unbuilt, a delete reads the files once",

		// Housekeeping, off every request's path.
		{"(*DB).PruneActivitySpans", "activity_spans"}: "the housekeeping pass drops the spans past their keep",
		{"(*DB).PruneSignInEvents", "sign_in_events"}:  "the housekeeping pass drops the sign-ins past their keep",
		{"(*DB).PruneAgentConnections", "tokens"}:      "the housekeeping pass drops ended connections",
		{"(*DB).PruneEndedTokens", "tokens"}:           "the housekeeping pass drops ended devices",
		{"(*DB).PruneWebSessions", "tokens"}:           "the housekeeping pass drops ended web sessions",
		{"(*DB).PrunePushState", "push_state"}:         "the pusher's pass drops the memory of accounts it no longer tells",
		{"(*DB).SealedCopies", "shares"}:               "the sweep of sealed passwords, once in the background after a boot",
		{"(*DB).SealedCopies", "scheduled"}:            "the sweep of sealed passwords, once in the background after a boot",
		{"(*DB).ShareIDs", "shares"}:                   "the boot's sweep of share directories reads every id",

		// The serving open's repairs. A boot that trusts its clean-close
		// record skips each but the Everyone pass.
		{"Open", "shares"}:         "rekeyNames, a boot repair",
		{"Open", "files"}:          "rekeyFolds, a boot repair",
		{"Open", "folders"}:        "rekeyFolds, a boot repair",
		{"Open", "users"}:          "sealPlainTOTP, a boot repair; and every account is put in Everyone",
		{"Open", "recovery_codes"}: "rekeyRecoveryCodes, a boot repair",
	},
}

func TestMain(m *testing.M) {
	driverName = statements.Name
	code := m.Run()
	if code == 0 {
		code = checkScans()
	}
	os.Exit(code)
}

// checkScans holds what the tests ran to acceptedScans, on a new volume,
// whose plans are the ones SQLite picks with no statistics to go by.
func checkScans() int {
	dir, err := os.MkdirTemp("", "metadb-scans")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	db, err := Open(dir)
	if err == nil {
		err = db.Close()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	raw, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer raw.Close()
	problems := statements.Check(raw, acceptedScans, wholeRun())
	if len(problems) == 0 {
		return 0
	}
	fmt.Fprintf(os.Stderr, "--- FAIL: whole-table reads (acceptedScans, scans_test.go)\n%s\nFAIL\n", strings.Join(problems, "\n"))
	return 1
}

// wholeRun reports whether every test of the package ran, which is when a
// statement the list accepts and none ran is known to be gone.
func wholeRun() bool {
	for _, name := range []string{"test.run", "test.skip", "test.fuzz", "test.bench", "test.list"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return false
		}
	}
	return !testing.Short()
}
