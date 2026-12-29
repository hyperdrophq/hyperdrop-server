package apibase

import (
	"errors"
	"testing"
)

// A health answer naming a login no honest server mints is refused whole.
func TestAHealthAnswerRefusesABadProviderID(t *testing.T) {
	err := Unmarshal([]byte(`{"status":"ok","loginProviders":[{"id":"a/b"}]}`), new(healthAnswer))
	var bad *BadServerAnswerError
	if !errors.As(err, &bad) {
		t.Fatalf("a provider id with a slash decoded with %v", err)
	}
	if err := Unmarshal([]byte(`{"status":"ok","loginProviders":[{"id":"slack"}]}`), new(healthAnswer)); err != nil {
		t.Fatalf("an honest health answer: %v", err)
	}
}
