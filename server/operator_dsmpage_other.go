//go:build !unix

package main

import (
	"fmt"
	"os"
)

// The DSM page runs only on a Synology NAS: it locks with flock and detaches
// its worker with setsid, so a build for a system without them has no
// dsmpage package and refuses both subcommands.

func runDSMPage() int {
	fmt.Fprintln(os.Stderr, "dsmpage: the DSM page runs only on a Synology NAS")
	return 2
}

func runDSMPageApply([]string) int {
	fmt.Fprintln(os.Stderr, "dsmpage-apply: the DSM page runs only on a Synology NAS")
	return 2
}
