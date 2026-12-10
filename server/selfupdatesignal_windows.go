package main

import "context"

// watchSelfUpdateSwitch does nothing on Windows, which has no SIGUSR1: the
// server runs there only as a development build, and follows the audit
// log's switch at its heartbeat reread alone. The signature is the
// SIGUSR1 watch's, so boot hands both the same function.
func watchSelfUpdateSwitch(context.Context, func()) {}
