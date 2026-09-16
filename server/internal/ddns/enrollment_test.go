package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClaimReturnsStructuredAccountApproval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPreconditionRequired)
		_, _ = w.Write([]byte(`{"code":"account-required","error":"Sign in to approve this free domain","approvalURL":"https://gethyperdrop.com/account/#code=approval","challenge":"bootstrap-nonce","expiresAt":2000000600}`))
	}))
	defer srv.Close()
	_, err := (&Client{BaseURL: srv.URL}).Claim(context.Background(), "myserver", "1111111111111111", "machine-credential")
	var serviceErr *ServiceError
	if !errors.As(err, &serviceErr) {
		t.Fatalf("account approval was not structured: %v", err)
	}
	data, _ := json.Marshal(serviceErr)
	var fields map[string]any
	_ = json.Unmarshal(data, &fields)
	if fields["approvalURL"] != "https://gethyperdrop.com/account/#code=approval" || fields["challenge"] != "bootstrap-nonce" || fields["expiresAt"] != float64(2000000600) {
		t.Fatalf("lost approval details: %s", data)
	}
	if serviceErr.Error() != "Sign in to approve this free domain" {
		t.Fatalf("raw credentials in error text: %s", serviceErr.Error())
	}
}

func TestPendingApprovalPersistsWithoutPublishingDNS(t *testing.T) {
	var updates int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/update" {
			updates++
		}
		w.WriteHeader(http.StatusPreconditionRequired)
		_, _ = w.Write([]byte(`{"code":"account-required","error":"Sign in to approve this free domain","approvalURL":"https://gethyperdrop.com/account/#code=approval","challenge":"bootstrap-nonce","expiresAt":2000000600}`))
	}))
	defer srv.Close()
	u, store := emptyUpdaterFor(t, srv)
	u.Now = func() time.Time { return time.Unix(2000000000, 0) }
	if err := u.Choose(context.Background(), "myserver", "1111111111111111"); err == nil {
		t.Fatal("pending approval reported as connected")
	}
	reloaded, err := Load(store.path)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(reloaded.Snapshot())
	var fields map[string]any
	_ = json.Unmarshal(data, &fields)
	approval, ok := fields["enrollment"].(map[string]any)
	if !ok || approval["challenge"] != "bootstrap-nonce" || approval["approvalURL"] != "https://gethyperdrop.com/account/#code=approval" {
		t.Fatalf("approval not retained across restart: %s", data)
	}
	if updates != 0 || reloaded.Configured() {
		t.Fatal("unapproved server published or became configured")
	}
}

func TestApprovedRetryCanProbeWhileClaimLockIsHeld(t *testing.T) {
	var updater *Updater
	approved := false
	var firstToken, connected string
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/claim" {
			var req struct {
				Token string `json:"token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if firstToken == "" {
				firstToken = req.Token
			} else if req.Token != firstToken {
				t.Error("retry changed machine credential")
			}
			if !approved {
				w.WriteHeader(428)
				_, _ = w.Write([]byte(`{"code":"account-required","approvalURL":"https://gethyperdrop.com/account/#code=test","challenge":"nonce","expiresAt":2000000600}`))
				return
			}
			proof := httptest.NewRecorder()
			updater.ServeEnrollmentChallenge(proof, httptest.NewRequest("GET", "/.well-known/hyperdrop-names", nil))
			if proof.Code != 200 || proof.Body.String() != "{\"challenge\":\"nonce\"}\n" {
				t.Errorf("proof %d %s", proof.Code, proof.Body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"alice"}`))
			return
		}
		_, _ = w.Write([]byte(`{"name":"alice","ip":"203.0.113.7","state":"active"}`))
	}))
	defer registry.Close()
	updater, _ = emptyUpdaterFor(t, registry)
	updater.Now = func() time.Time { return time.Unix(2000000000, 0) }
	updater.Connected = func(fqdn string) error { connected = fqdn; return nil }
	_ = updater.Choose(context.Background(), "alice", "server")
	approved = true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := updater.Choose(ctx, "alice", "server"); err != nil {
		t.Fatal(err)
	}
	if connected != "alice.hyperdrop.link" || !updater.Store().Configured() {
		t.Fatal("approved connection not activated")
	}
	proof := httptest.NewRecorder()
	updater.ServeEnrollmentChallenge(proof, httptest.NewRequest("GET", "/.well-known/hyperdrop-names", nil))
	if proof.Code != 404 {
		t.Fatal("completed approval still exposes challenge")
	}
}

func TestExpiredApprovalDoesNotServeAChallenge(t *testing.T) {
	s, _ := tempStore(t)
	_ = s.BeginClaim("alice", "machine", "server")
	u := NewUpdater(s, &Client{}, nil)
	u.Now = func() time.Time { return time.Unix(2000000000, 0) }
	if err := u.rememberEnrollment(&ServiceError{ApprovalURL: "https://gethyperdrop.com/account/#code=test", Challenge: "nonce", ExpiresAt: 2000000001}); err != nil {
		t.Fatal(err)
	}
	u.Now = func() time.Time { return time.Unix(2000000002, 0) }
	proof := httptest.NewRecorder()
	u.ServeEnrollmentChallenge(proof, httptest.NewRequest("GET", "/.well-known/hyperdrop-names", nil))
	if proof.Code != 404 {
		t.Fatal("expired proof served")
	}
}

func TestPendingApprovalRetainsCustomDNSUntilConnected(t *testing.T) {
	s, _ := tempStore(t)
	custom := &HTTPConfig{Mode: "external", Domain: "drop.example.com"}
	_ = s.change(func(st *State) { st.Custom = custom })
	if err := s.BeginClaim("alice", "machine", "server"); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Custom == nil {
		t.Fatal("approval discarded current DNS config")
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Custom == nil {
		t.Fatal("cancelling approval discarded DNS config")
	}
	_ = s.BeginClaim("alice", "machine", "server")
	if err := s.ConfirmClaim(); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Custom != nil {
		t.Fatal("connected free name retained obsolete DNS config")
	}
}
