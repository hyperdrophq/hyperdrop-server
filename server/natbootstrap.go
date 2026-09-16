package main

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"time"
)

// bootstrapCertificateSelector maps an empty SNI to the observed public IP.
// A forwarded NAS connection's local address is private, so CertMagic cannot
// infer that subject from the socket. Never change its shared config or the
// original ClientHello; ordinary domain SNI retains CertMagic's normal selection.
type bootstrapCertificateSelector struct {
	publicIP       atomic.Pointer[string]
	getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

func (s *bootstrapCertificateSelector) observe(ip string) {
	if isPublicIPv4(ip) {
		s.publicIP.Store(&ip)
	}
}

func (s *bootstrapCertificateSelector) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.ServerName == "" {
		if ip := s.publicIP.Load(); ip != nil {
			copy := *hello
			copy.ServerName = *ip
			return s.getCertificate(&copy)
		}
	}
	return s.getCertificate(hello)
}

// bootstrapIPCertificate makes pre-DNS NAS sign-in possible through the router's
// public IPv4. Observation is credential-free; only a validated public address
// is offered to ACME. ACME still proves inbound reachability on forwarded ports.
// Retry observation/registration independently of account enrollment so an
// offline first boot cannot permanently strand the setup wizard.
func bootstrapIPCertificate(ctx context.Context, retryInterval, refreshInterval time.Duration, observe func(context.Context) (string, error), manage func(string) error) {
	managedIP := ""
	for ctx.Err() == nil {
		interval := retryInterval
		ip, err := observe(ctx)
		if err == nil && isPublicIPv4(ip) {
			if ip == managedIP || manage(ip) == nil {
				managedIP = ip
				interval = refreshInterval
			}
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
