package migrate

import "time"

// SetRetryWait shortens the stall backoff for tests. Production always uses
// stallRetry — a migration that retries every 10ms against a dead box would be
// a denial of service on its own destination.
func SetRetryWait(ct *Controller, d time.Duration) { ct.retryWait = d }
