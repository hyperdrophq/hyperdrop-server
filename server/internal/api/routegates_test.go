package api

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// Which routes must refuse while the store is FROZEN for a migration cutover.
//
// A write accepted during the freeze is silently undone by the cutover's
// re-sync: the client is told it worked, and the change is gone. The gate that
// prevents that is opt-in per route, so before routegates.go the only thing
// standing between a new route and that bug was the author remembering to type
// `refuseReadOnly` into a line that already had three other wrappers on it.
//
// This walks the finished route table and forces a DECISION per mutating
// route, the same shape as origincoverage_test.go and receivecoverage_test.go.
// A new POST/PUT/PATCH/DELETE that nobody classified fails the build.
type freezePolicy int

const (
	// refusedWhenFrozen: an ordinary mutation. Must answer 409 read-only.
	refusedWhenFrozen freezePolicy = iota
	// servesWhenFrozen: deliberately still answers while frozen, each for a
	// stated reason. These are the exceptions, and they are listed one by one
	// so adding to them is a visible act.
	servesWhenFrozen
)

// Every mutating route in the table, and what it owes a frozen server.
var freezePolicies = map[string]freezePolicy{
	// The migration's own control surface: it must keep working while frozen,
	// the freeze being something it caused and has to be able to undo.
	"POST /api/migrate":          servesWhenFrozen,
	"DELETE /api/migrate":        servesWhenFrozen,
	"POST /api/migrate/cutover":  servesWhenFrozen,
	"POST /api/migrate/rollback": servesWhenFrozen,
	"POST /api/migrate/finish":   servesWhenFrozen,
	"POST /api/migrate/probe":    servesWhenFrozen,
	"POST /api/migrate/session":  servesWhenFrozen,
	// The DESTINATION side of a migration. The destination is not the frozen
	// one; these are how it receives the source's data.
	"POST /api/migrate/blobs/missing":       servesWhenFrozen,
	"PUT /api/migrate/blobs/{hash}":         servesWhenFrozen,
	"PUT /api/migrate/shares/{id}":          servesWhenFrozen,
	"PUT /api/migrate/shares/{id}/sidecars": servesWhenFrozen,
	"DELETE /api/migrate/shares/{id}":       servesWhenFrozen,
	"PUT /api/migrate/users":                servesWhenFrozen,
	"PUT /api/migrate/identity":             servesWhenFrozen,
	"POST /api/migrate/finalize":            servesWhenFrozen,
	// A stream share relays off the sharer's disk; nothing lands in the store,
	// so an in-flight one keeps serving (and can still be stopped) while the
	// source is frozen for cutover.
	"POST /api/stream/jobs/{job}":       servesWhenFrozen,
	"POST /api/stream/jobs/{job}/error": servesWhenFrozen,
	"DELETE /api/stream/{id}":           servesWhenFrozen,
	// The upload speed probe counts and discards its body: it writes nothing.
	"POST /api/speedtest": servesWhenFrozen,
	// Reading a share's bytes behind a password is a READ; the POST is only
	// how the form is submitted.
	"POST /unlock/{id}": servesWhenFrozen,
	// The blob probe is a read, answerable while frozen so a backup or a
	// restore can be planned against a frozen box.
	"POST /api/restore/blobs/missing": servesWhenFrozen,
	// Exporting the managed-name recovery token READS it and writes nothing;
	// it is a POST because the step-up password rides the body, not because it
	// mutates. A frozen box is one whose recovery copy someone still wants.
	"POST /api/ddns/recovery-token": servesWhenFrozen,
	// Sign-out revokes this device's own token, which is not store state.
	"DELETE /api/auth/token": servesWhenFrozen,
	"POST /api/auth/login":   servesWhenFrozen,
}

// The gate helpers a mutating route may be registered through. A route wearing
// none of them is unclassified by construction.
var writeGateNames = []string{
	"h.write(", "h.heavyWrite(", "h.adminWrite(", "h.adminHeavyWrite(",
	"h.mintWrite(", "h.anonWrite(",
}

// Every mutating route either wears a write gate or is listed as an exception.
// Reading the source rather than the behaviour here, because "which gate" is
// exactly what the table is supposed to make visible at a glance.
func TestEveryMutatingRouteIsGatedOrWaived(t *testing.T) {
	src := apiSourceLines(t)
	for _, rt := range registeredRoutes(t) {
		switch rt.Method {
		case "POST", "PUT", "PATCH", "DELETE":
		default:
			continue
		}
		key := rt.Method + " " + rt.Pattern
		line := registrationLine(t, src, rt.Method, rt.Pattern)

		gated := false
		for _, g := range writeGateNames {
			if strings.Contains(line, g) {
				gated = true
				break
			}
		}
		policy, listed := freezePolicies[key]
		switch {
		case gated && listed && policy == servesWhenFrozen:
			t.Errorf("%s wears a write gate but is listed as serving while frozen: "+
				"pick one", key)
		case gated:
			// Gated and not waived: correct.
		case listed && policy == servesWhenFrozen:
			// Deliberately ungated, with a reason recorded above.
		default:
			t.Errorf("%s mutates but passes through no write gate.\n"+
				"Register it with one of %v, or add it to freezePolicies with the "+
				"reason it must still answer while the store is frozen for a cutover.",
				key, writeGateNames)
		}
	}
}

// The gate is not merely present but effective. ONE route per gate helper, so
// removing `refuseReadOnly` from any of the six turns this red. The
// source-reading test above proves a route is SPELLED with a gate; this proves
// the gate gates.
//
// The assertion is the read-only CODE, not the 409 status: PUT /api/domain
// answers 409 when thawed too (its DNS check), so a status-only assertion
// would pass with the gate removed, which is exactly the hole this test exists
// to close.
func TestEveryWriteGateRefusesWhileFrozen(t *testing.T) {
	for _, tc := range []struct{ gate, method, path, body string }{
		{"mintWrite", "POST", "/api/shares", `{"name":"x"}`},
		{"heavyWrite", "PATCH", "/api/shares/Qx7mK2pR9v", `{"name":"y"}`},
		{"write", "DELETE", "/api/shares/Qx7mK2pR9v", ""},
		{"adminWrite", "DELETE", "/api/ddns", ""},
		{"adminHeavyWrite", "POST", "/api/users", `{"username":"bob","quotaBytes":0}`},
		{"anonWrite", "PUT", "/req/Qx7mK2pR9v/files/a.txt", "hello"},
	} {
		api, st := newTestAPIStore(t)
		st.SetReadOnly(true)
		// anonWrite carries no bearer: its auth is the request id plus the
		// password cookie, checked inside the handler.
		token := testToken
		if tc.gate == "anonWrite" {
			token = ""
		}
		rec := doReq(t, api, tc.method, tc.path, token, tc.body)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"read-only"`) {
			t.Errorf("%s (%s %s) while frozen: %d %s, want 409 read-only",
				tc.gate, tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

// Every gate helper the route table offers is exercised above, so a seventh
// cannot be added without a frozen-store case of its own.
func TestEveryWriteGateHasFrozenCoverage(t *testing.T) {
	covered := map[string]bool{
		"mintWrite": true, "heavyWrite": true, "write": true,
		"adminWrite": true, "adminHeavyWrite": true, "anonWrite": true,
	}
	for _, g := range writeGateNames {
		name := strings.TrimSuffix(strings.TrimPrefix(g, "h."), "(")
		if !covered[name] {
			t.Errorf("%s is a write gate with no case in "+
				"TestEveryWriteGateRefusesWhileFrozen", name)
		}
	}
	if len(covered) != len(writeGateNames) {
		t.Errorf("%d gates listed, %d covered", len(writeGateNames), len(covered))
	}
}

// apiSourceLines is api.go split into lines, for the registration lookup below.
func apiSourceLines(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatalf("read api.go: %v", err)
	}
	return strings.Split(string(src), "\n")
}

// registrationLine finds the mux line that registers one route, so the test
// can read which gate helper it was given.
func registrationLine(t *testing.T, lines []string, method, pattern string) string {
	t.Helper()
	needle := `"` + method + " " + pattern + `"`
	for _, l := range lines {
		if strings.Contains(l, needle) {
			return l
		}
	}
	t.Fatalf("no mux registration line found for %s %s", method, pattern)
	return ""
}
