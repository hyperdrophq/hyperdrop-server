package flow

import "testing"

// The same rules the Swift wizard applied (ServerManagementModel.isUsableDomain,
// FreeName.looksLikeAName), so a value the page accepts is one setup accepts.
func TestUsableDomain(t *testing.T) {
	ok := []string{"share.example.com", "example.com", "a-b.co.uk", "SHARE.Example.COM", " share.example.com ", "1.example.com", "203.0.113.9.example.com"}
	for _, d := range ok {
		if _, good := UsableDomain(d); !good {
			t.Errorf("%q refused", d)
		}
	}
	bad := []string{"", "   ", "localhost", "203.0.113.9", "192.168.1.50", "share", ".", "-share.example.com", "share-.example.com", "share..example.com", "dr op.example.com", "dr_op.example.com"}
	for _, d := range bad {
		if _, good := UsableDomain(d); good {
			t.Errorf("%q accepted", d)
		}
	}
	if got, _ := UsableDomain(" SHARE.Example.COM. "); got != "share.example.com" {
		t.Fatalf("normalized %q", got)
	}
}

// The server's username rule, which flow takes from core/accountrule.
func TestValidUsername(t *testing.T) {
	for _, n := range []string{"admin", "ops", "a.b", "a_b", "a-b", "user.name_1-2", "abc", "0123456789abcdefghijklmnopqrstuv"} {
		if !ValidUsername(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", "ab", "Admin", "ADMIN", "a b", "a@b", "ad/min", "0123456789abcdefghijklmnopqrstuvw", " admin", "admin ", "ädmin"} {
		if ValidUsername(n) {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestFreeNameRules(t *testing.T) {
	if NormalizeName("  MyNas ") != "mynas" {
		t.Fatal("normalize")
	}
	for _, n := range []string{"mynas", "a-b-c-d", "12345", "abcde"} {
		if !LooksLikeAName(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"abcd", "-abcde", "abcde-", "ab--cd", "ab.cd", "ABCDE", "a b c d e", "abcdefghijklmnopqrstuvwxyz0123456789"} {
		if LooksLikeAName(n) {
			t.Errorf("%q accepted", n)
		}
	}
	if FQDN("mynas") != "mynas.hyperdrop.link" {
		t.Fatal("fqdn")
	}
	if !IsManagedDomain("MyNas.hyperdrop.link.") || !IsManagedDomain("mynas.hyperdrop.link..") || IsManagedDomain("a.b.hyperdrop.link") || IsManagedDomain("share.example.com") {
		t.Fatal("managed domain rule")
	}
}
