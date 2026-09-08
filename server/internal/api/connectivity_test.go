package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/store"
)

func TestConnectivityIsAdminOnlyAndConfigurationRequiresPassword(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	um := testUsers(t)
	guest := seedUser(t, um, "guest")
	dom := testDomain(t)
	s, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	u := ddns.NewUpdater(s, &ddns.Client{}, func(context.Context) (string, bool) { return "8.8.8.8", true })
	u.Domain = func() string { return "drop.example.com" }
	u.ProbeHost = func(_ context.Context, host, ip string) ddns.HostStatus {
		return ddns.HostStatus{Host: host, DNS: "current", HTTPS: "valid"}
	}
	t.Cleanup(u.Stop)
	h := New(st, um, "test", dom, u)
	for _, token := range []string{"", guest} {
		if rec := doReq(t, h, "GET", "/api/connectivity", token, ""); rec.Code == 200 {
			t.Fatal("connectivity exposed to a non-admin")
		}
	}
	config := map[string]any{"mode": "external", "domain": "drop.example.com", "secrets": map[string]string{"token": "sensitive-provider-token"}}
	request := map[string]any{"config": config, "currentPassword": "wrong"}
	data, _ := json.Marshal(request)
	if rec := doReq(t, h, "PUT", "/api/connectivity", testToken, string(data)); rec.Code == 200 {
		t.Fatal("wrong step-up password accepted")
	}
	if s.Snapshot().Custom != nil {
		t.Fatal("failed authentication mutated config")
	}
	request["currentPassword"] = testAdminPassword
	data, _ = json.Marshal(request)
	rec := doReq(t, h, "PUT", "/api/connectivity", testToken, string(data))
	if rec.Code != http.StatusOK {
		t.Fatalf("configure: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "sensitive-provider-token") || strings.Contains(rec.Body.String(), "currentPassword") {
		t.Fatal("configuration secrets leaked")
	}
	if s.Snapshot().Custom.Secrets["token"] != "sensitive-provider-token" {
		t.Fatal("credential was not persisted")
	}
	st.SetReadOnly(true)
	if rec := doReq(t, h, "PUT", "/api/connectivity", testToken, string(data)); rec.Code != 409 {
		t.Fatalf("read-only config: %d", rec.Code)
	}
}

func TestFinalizeTransfersCustomConfigurationAndAssignment(t *testing.T) {
	h, u, _ := migrateAPIWithDDNS(t)
	tok := openSession(t, h)
	body := `{"domain":"drop.example.com","assignedName":"alice","customDNS":{"mode":"external","domain":"drop.example.com","secrets":{"token":"private"}}}`
	rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body)
	if rec.Code != 200 {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}
	s := u.Store().Snapshot()
	if s.Custom == nil || s.Custom.Secrets["token"] != "private" || s.AssignedName != "alice" {
		t.Fatal("DNS configuration or assignment lost in migration")
	}
	if strings.Contains(rec.Body.String(), "private") {
		t.Fatal("finalize response leaked secret")
	}
}

func TestFinalizeRefusesMismatchedCustomDomainBeforeSavingCredentials(t *testing.T) {
	h, u, _ := migrateAPIWithDDNS(t)
	tok := openSession(t, h)
	body := `{"domain":"drop.example.com","customDNS":{"mode":"external","domain":"other.example.com","secrets":{"token":"private"}}}`
	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body); rec.Code != 400 {
		t.Fatalf("mismatched domain accepted: %d", rec.Code)
	}
	if u.Store().Snapshot().Custom != nil {
		t.Fatal("refused handover persisted credentials")
	}
}
