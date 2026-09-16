package main

import (
	"context"
	"time"
)

// bootstrapIPCertificate makes pre-DNS NAS sign-in possible through the router's
// public IPv4. Observation is credential-free; only a validated public address
// is offered to ACME. ACME still proves inbound reachability on forwarded ports.
// Retry observation/registration independently of account enrollment so an
// offline first boot cannot permanently strand the setup wizard.
func bootstrapIPCertificate(ctx context.Context, interval time.Duration, observe func(context.Context) (string, error), manage func(string) error) {
	for {
		ip, err := observe(ctx)
		if err == nil && isPublicIPv4(ip) && manage(ip) == nil {
			return
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
