package main

import (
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
