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
	bootstrapIPCertificate(ctx, time.Millisecond, time.Millisecond, func(context.Context) (string, error) {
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
		cancel()
		return nil
	})
	if observations != 4 || registrations != 2 {
		t.Fatalf("observers=%d registrations=%d", observations, registrations)
	}
}

func TestNASBootstrapRefreshesChangedIPAndDeduplicatesRegistration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	observed := 0
	registered := []string{}
	bootstrapIPCertificate(ctx, time.Millisecond, time.Millisecond, func(context.Context) (string, error) {
		observed++
		switch observed {
		case 1, 2:
			return "8.8.4.4", nil
		case 3:
			return "192.168.1.8", nil
		case 4:
			return "", errors.New("temporary observation failure")
		default:
			return "8.8.8.8", nil
		}
	}, func(ip string) error {
		registered = append(registered, ip)
		if len(registered) == 2 {
			cancel()
		}
		return nil
	})
	if observed != 5 || len(registered) != 2 || registered[0] != "8.8.4.4" || registered[1] != "8.8.8.8" {
		t.Fatalf("observations=%d registrations=%v", observed, registered)
	}
}
