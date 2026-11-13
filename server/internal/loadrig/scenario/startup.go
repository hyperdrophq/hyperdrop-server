package scenario

import (
	"context"
	"fmt"
	"time"

	"hyperdrop/server/internal/loadrig/report"
)

const (
	valHealthyAfter    = "healthy after"
	valFirstPassAfter  = "first pass logged after"
	valFirstPass       = "first pass"
	valPeakToFirstPass = "peak memory to first pass"

	// memoryHold is how long after the first pass the settled memory is read.
	memoryHold = 30 * time.Second
)

// memoryAfterName names the memory read hold after the first pass.
func memoryAfterName(hold time.Duration) string {
	return fmt.Sprintf("memory %s after first pass", hold)
}

var startupScenario = Scenario{
	Name: "startup",
	About: "A restart on the volume: how long until the server answers healthy, until its first housekeeping " +
		"pass is logged and what each of that pass's steps took, its peak memory up to then, and its memory 30 s later.",
	NeedsLocal: true,
	Run:        startup,
}

func startup(ctx context.Context, e Env, rec *report.Recorder) error {
	healthy, err := e.Target.Restart(ctx)
	if err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	answered := time.Now()
	rec.Value(valHealthyAfter, healthy.Seconds(), "s")

	line, err := e.Target.WaitLog(ctx, firstPassPrefix)
	if err != nil {
		return fmt.Errorf("waiting for the first pass: %w", err)
	}
	rec.Value(valFirstPassAfter, (healthy + time.Since(answered)).Seconds(), "s")
	if _, peak, ok := e.Target.Memory(); ok {
		rec.Value(valPeakToFirstPass, mib(peak), "MiB")
	} else {
		rec.NotAvailable(valPeakToFirstPass, "the server's memory is not readable")
	}
	pass, err := parsePass(line)
	if err != nil {
		return err
	}
	pass.record(rec, valFirstPass)

	hold := e.hold(memoryHold)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(hold):
	}
	name := memoryAfterName(hold)
	if !answering(e.Target) {
		return errStopped
	}
	if cur, _, ok := e.Target.Memory(); ok {
		rec.Value(name, mib(cur), "MiB")
	} else {
		rec.NotAvailable(name, "the server's memory is not readable")
	}
	return nil
}
