//go:build !darwin

package sharefs

import "os"

// runSyncWorkers is how many of a run's syncs run at once: on ext4 the
// journal commits concurrent fsyncs together, so syncs issued one after
// another cost a commit each and syncs issued at once share them.
const runSyncWorkers = 16

// syncWritten makes f's written data and metadata durable.
func syncWritten(f *os.File) error { return f.Sync() }

// flushesDrive is whether a run ends its syncs with one more of a file it
// wrote; syncWritten is already durable here.
const flushesDrive = false
