//go:build !unix

package metadb

import (
	"testing"
	"time"
)

// Keep the monotonic wall clock on systems without getrusage.
var publishEpoch = time.Now()

func publishClock(*testing.T) time.Duration { return time.Since(publishEpoch) }
