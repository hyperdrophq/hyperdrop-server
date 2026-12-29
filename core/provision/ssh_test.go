package provision

import (
	"errors"
	"testing"
)

func TestClassifyConnectErrorAuth(t *testing.T) {
	raw := errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	err := classifyConnectError(raw)
	if !errors.Is(err, ErrAuth) {
		t.Fatal("credential rejection must map to ErrAuth")
	}
	if err.Error() != raw.Error() {
		t.Fatalf("original message must be preserved: %q", err.Error())
	}
	if !errors.Is(err, raw) {
		t.Fatal("original error must stay in the chain")
	}
}

func TestClassifyConnectErrorPassthrough(t *testing.T) {
	for _, raw := range []error{
		errors.New("dial tcp 203.0.113.9:22: i/o timeout"),
		errors.New("ssh: handshake failed: EOF"),
	} {
		got := classifyConnectError(raw)
		if got != raw {
			t.Fatalf("non-auth error must pass through: %v", got)
		}
		if errors.Is(got, ErrAuth) {
			t.Fatalf("non-auth error classified as ErrAuth: %v", raw)
		}
	}
	if classifyConnectError(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}
