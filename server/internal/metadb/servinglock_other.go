//go:build !unix

package metadb

import "os"

// takeServingLock is lockServing on a system this build takes no lock on.
func takeServingLock(string) (*os.File, lockState, error) { return nil, lockUnsupported, nil }
