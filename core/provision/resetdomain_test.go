package provision

import (
	"strings"
	"testing"
)

// A reset that takes a new domain tells the script to forget the stored
// domain and free name; a reset that keeps the domain does not.
func TestAResetWithANewDomainForgetsTheStoredOne(t *testing.T) {
	env := strings.Join(envAssigns(Request{AdminPassword: "pw", ResetAdmin: true, ResetDomain: true}), " ")
	if !strings.Contains(env, "HYPERDROP_RESET_ADMIN=1") || !strings.Contains(env, "HYPERDROP_RESET_DOMAIN=1") {
		t.Fatalf("env %q", env)
	}
	env = strings.Join(envAssigns(Request{AdminPassword: "pw", ResetAdmin: true}), " ")
	if strings.Contains(env, "HYPERDROP_RESET_DOMAIN") {
		t.Fatalf("a reset keeping the domain must not forget it: %q", env)
	}
	if !strings.Contains(string(Script), `rm -f "$DATA_DIR/domain" "$DATA_DIR/ddns"`) {
		t.Fatal("provision.sh does not forget the stored domain and free name on HYPERDROP_RESET_DOMAIN=1")
	}
}
