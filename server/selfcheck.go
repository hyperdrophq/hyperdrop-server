package main

import (
	"net"
	"net/http"
	"time"
)

// waitServing reports whether url answers 200 before the deadline, probing
// every interval. It is the boot self-check's engine: run against the
// server's own plain-HTTP health route so a process that starts but cannot
// serve exits nonzero instead of sitting active-but-broken, which is the
// state the updater's rollback cannot see.
func waitServing(url string, deadline, interval time.Duration) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	end := time.Now().Add(deadline)
	for {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(interval)
	}
}

// selfCheckURL is the health URL the boot self-check dials for the plain-HTTP
// listen address addr: the listener's own host, or loopback when addr names
// none or the unspecified address, since a server bound to one address
// refuses a dial to any other. ok is false for an address without a port.
func selfCheckURL(addr string) (url string, ok bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", false
	}
	switch ip := net.ParseIP(host); {
	case host == "" || (ip != nil && ip.To4() != nil && ip.IsUnspecified()):
		host = "127.0.0.1"
	case ip != nil && ip.IsUnspecified():
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/api/health", true
}
