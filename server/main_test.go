package main

import "testing"

func TestTLSSubject(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.10": "203.0.113.10",
		"":              "",
		"192.168.1.53": "", // private → plain HTTP
		"not-an-ip":     "",
		"2001:db8::1":  "", // IPv6 deferred
	} {
		if got := tlsSubject(ip); got != want {
			t.Errorf("tlsSubject(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestIsPublicIPv4Boundaries(t *testing.T) {
	for ip, want := range map[string]bool{
		"203.0.113.10":   true, // real VPS
		"8.8.8.8":         true,
		"100.63.255.255":  true,  // just below CGNAT
		"100.64.0.0":      false, // CGNAT start
		"100.127.255.255": false, // CGNAT end
		"100.128.0.0":     true,  // just above CGNAT
		"172.15.0.1":      true,  // below 172.16/12
		"172.16.0.1":      false,
		"172.31.255.255":  false,
		"172.32.0.1":      true, // above 172.16/12
		"0.0.0.0":         false,
		"0.1.2.3":         false, // 0/8 this-network
		"223.255.255.255": true,  // top of unicast space
		"240.0.0.1":       false, // class E reserved
		"255.255.255.255": false, // broadcast
	} {
		if got := isPublicIPv4(ip); got != want {
			t.Errorf("isPublicIPv4(%q) = %v, want %v", ip, got, want)
		}
	}
}
