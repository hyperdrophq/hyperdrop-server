package api

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// No flow file names a kind: only the kind files and the deployment do, and
// only the saml kind's file imports the saml package.
func TestNoFlowFileNamesAKind(t *testing.T) {
	allowed := map[string]bool{"loginkinds.go": true, "loginkind_slack.go": true, "loginkind_oidc.go": true,
		"loginkind_saml.go": true, "server.go": true}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, _ := os.ReadFile(f)
		if f != "loginkind_saml.go" && bytes.Contains(src, []byte(`"hyperdrop/server/internal/login/saml"`)) {
			t.Errorf("%s imports the saml package", f)
		}
		if allowed[f] {
			continue
		}
		if bytes.Contains(src, []byte(`"hyperdrop/server/internal/login/slack"`)) {
			t.Errorf("%s imports the slack package", f)
		}
		if regexp.MustCompile(`Kind [!=]= "(slack|google|microsoft|okta|oidc|keycloak|authentik|saml)"`).Match(src) {
			t.Errorf("%s compares a login's kind", f)
		}
	}
}

func TestSlackIsAKind(t *testing.T) {
	k, ok := kindOf("slack")
	if !ok || k.name != "Slack" || k.directory != dirPull || k.pkce || k.scim {
		t.Fatalf("slack = %+v, %v", k, ok)
	}
	if _, ok := kindOf("nope"); ok {
		t.Fatal("an unknown kind is in the table")
	}
}
