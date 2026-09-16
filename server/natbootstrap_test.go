package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNASBootstrapRetriesUntilTrustedPublicIPCanBeManaged(t *testing.T) {
	observations, registrations := 0, 0
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	bootstrapIPCertificate(ctx, time.Millisecond, func(context.Context) (string, error) {
		observations++
		switch observations {
		case 1:
			return "", errors.New("offline")
		case 2:
			return "192.168.1.2", nil
		default:
			return "8.8.4.4", nil
		}
	}, func(subject string) error {
		if subject != "8.8.4.4" {
			t.Fatalf("untrusted bootstrap subject %q", subject)
		}
		registrations++
		if registrations == 1 {
			return errors.New("temporary certificate registration failure")
		}
		return nil
	})
	if observations != 4 || registrations != 2 {
		t.Fatalf("observers=%d registrations=%d", observations, registrations)
	}
}
