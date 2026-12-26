//go:build unix

package main

import "hyperdrop/server/dsmpage"

// runDSMPage is the dsmpage subcommand: the DSM page's CGI.
func runDSMPage() int { return dsmpage.Serve() }

// runDSMPageApply is the dsmpage-apply subcommand: the DSM page's Save worker.
func runDSMPageApply(args []string) int { return dsmpage.RunApply(args) }
