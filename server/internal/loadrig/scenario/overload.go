package scenario

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hyperdrop/server/internal/loadrig/report"
	"hyperdrop/server/internal/loadrig/target"
	"hyperdrop/server/internal/loadrig/volume"
)

const (
	opListBefore    = "list page before flood"
	opHealthFlood   = "health during flood"
	floodListOp     = "flood list page"
	floodDownloadOp = "flood download"

	valConnsPerAddress  = "load guard connections per address"
	valFloodOpen        = "flood requests open"
	valFloodPerAddress  = "flood requests open per address"
	valFloodRefusals    = "flood refusals (429 or 503 busy)"
	valFloodClosed      = "flood connections the load guard closed"
	valListMedianBefore = "list page median before flood"
	valMemoryBefore     = "memory before flood"
	valPeakDuring       = "peak memory during flood"
	valRecovery         = "recovered after"
	valRecoveryRequests = "list requests until recovered"

	// floodTimesLimit is how many times the per-address limit of open
	// requests the flood holds from each address.
	floodTimesLimit = 4
	// floodMostOpen bounds the flood's requests over every address, and so
	// the goroutines and connections the rig opens.
	floodMostOpen = 2048
	// floodHold is how long the flood runs.
	floodHold = 30 * time.Second
	// floodPause is how long a flood request that was refused or failed
	// waits before the next: a refusal closes its connection, and the pause
	// bounds how fast the flood opens new ones.
	floodPause = 10 * time.Millisecond
	// healthEvery is the pace of the health probe during the flood.
	healthEvery = 200 * time.Millisecond
	// baselineLists is how many listing requests set the pre-flood median.
	baselineLists = 20
	// recoveryStreak is how many listing requests in a row must succeed, each
	// under recoverySlower times the pre-flood median, for the server to
	// count as recovered.
	recoveryStreak = 20
	recoverySlower = 2
	// recoveryWait is how long the server gets to recover, scaled, and never
	// less than recoveryLeast.
	recoveryWait  = 2 * time.Minute
	recoveryLeast = 20 * time.Second
)

var overloadScenario = Scenario{
	Name: "overload",
	About: "A flood from every source address of 4 times the per-address limit of open requests (128), at most 2048 " +
		"in all, half on the largest account's listing page and half on a public file download, for 30 s, while " +
		"one client asks /api/health every 200 ms. Reported: the flood's answers by code (a failed connection is " +
		"the load guard closing one past the 256 an address may hold), the health probe (any " +
		"failure is wrong), peak memory, and how long after the flood until 20 listing requests in a row succeed " +
		"under twice their pre-flood median. Only on a server the rig started: on a server named by URL the flood " +
		"would be an outage.",
	NeedsLocal: true,
	Run:        overload,
}

func overload(ctx context.Context, e Env, rec *report.Recorder) error {
	acct, err := e.largest()
	if err != nil {
		return err
	}
	dl, ok := e.find(func(s volume.ShareSpec) bool {
		return s.Kind == volume.Plain && s.Files == 1 && visitable(s, time.Now())
	})
	if !ok {
		return Skip("the plan holds no share of one file to download")
	}
	dlToken, err := e.token(dl.Owner)
	if err != nil {
		return err
	}
	probe := e.probe()
	defer probe.Close()
	share, err := readShare(ctx, probe, "probe", dl.ID, dlToken)
	if err != nil {
		return fmt.Errorf("reading share %s: %w", dl.ID, err)
	}
	if len(share.Files) != 1 {
		return fmt.Errorf("share %s of one file answered %d files", dl.ID, len(share.Files))
	}
	downloadPath := "/download/" + dl.ID + "/" + share.Files[0].Slug

	c := e.client(rec, 0)
	defer c.Close()
	var took []time.Duration
	if err := repeat(ctx, e, count(baselineLists), func() error {
		began := time.Now()
		err := c.Do(ctx, opListBefore, http.MethodGet, "/api/shares", acct.Token, nil, wantStatus(http.StatusOK))
		if err == nil {
			took = append(took, time.Since(began))
		}
		return err
	}); err != nil {
		return err
	}
	if len(took) == 0 {
		return fmt.Errorf("no listing request succeeded before the flood")
	}
	slices.Sort(took)
	median := took[len(took)/2]
	rec.Value(valListMedianBefore, median.Seconds()*1000, "ms")
	if cur, _, ok := e.Target.Memory(); ok {
		rec.Value(valMemoryBefore, mib(cur), "MiB")
	} else {
		rec.NotAvailable(valMemoryBefore, "the server's memory is not readable")
	}

	stopHealth := make(chan struct{})
	healthy := make(chan struct{})
	var peak int64
	var peakOK bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		hc := e.client(rec, 0)
		defer hc.Close()
		tick := time.NewTicker(healthEvery)
		defer tick.Stop()
		for first := true; ; first = false {
			hc.Do(ctx, opHealthFlood, http.MethodGet, "/api/health", "", nil, wantStatus(http.StatusOK))
			if cur, _, ok := e.Target.Memory(); ok {
				peak, peakOK = max(peak, cur), true
			}
			if first {
				close(healthy)
			}
			select {
			case <-stopHealth:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	<-healthy

	perAddress := min(floodTimesLimit*perAddressRequests, floodMostOpen/e.addresses())
	rec.Value(valFloodOpen, float64(perAddress*e.addresses()), "requests")
	rec.Value(valFloodPerAddress, float64(perAddress), "requests")
	rec.Value(valSources, float64(e.addresses()), "addresses")
	rec.Value(valPerAddress, perAddressRequests, "requests")
	rec.Value(valConnsPerAddress, perAddressConns, "connections")
	floodRec := report.NewRecorder()
	closes := map[string]*atomic.Int64{floodListOp: new(atomic.Int64), floodDownloadOp: new(atomic.Int64)}
	began := time.Now()
	err = parallel(ctx, e, floodRec, perAddress*e.addresses(), until(began.Add(e.hold(floodHold))), func(w int, fc *target.Client) error {
		op, path, token := floodListOp, "/api/shares", acct.Token
		if w%2 == 1 {
			op, path, token = floodDownloadOp, downloadPath, ""
		}
		served := false
		err := fc.Do(ctx, op, http.MethodGet, path, token, nil, func(r *http.Response) error {
			served = r.StatusCode == http.StatusOK
			return nil
		})
		if err != nil && closedByGuard(err) {
			closes[op].Add(1)
		}
		if !served {
			select {
			case <-ctx.Done():
			case <-time.After(floodPause):
			}
		}
		return nil
	})
	stopped := time.Now()
	close(stopHealth)
	wg.Wait()
	if err != nil {
		return err
	}
	closed := map[string]int{}
	for op, n := range closes {
		closed[op] = int(n.Load())
	}
	floodAnswers(rec, floodRec.Scenario("flood", stopped.Sub(began)), closed)
	if peakOK {
		rec.Value(valPeakDuring, mib(peak), "MiB")
	} else {
		rec.NotAvailable(valPeakDuring, "the server's memory is not readable")
	}
	return recovery(ctx, e, rec, probe, acct.Token, median, stopped)
}

// floodAnswers writes the flood's answers into rec: each op's rate, its
// answers by code and the median of those served. closed counts, by op, the
// requests whose connection the load guard closed (closedByGuard), which it
// does to one past its address's limit as it is accepted: they are answers.
// Every other answer neither served nor refused by a limit is wrong,
// including a connection refused or a timeout.
func floodAnswers(rec *report.Recorder, sc report.Scenario, closed map[string]int) {
	refused, closes := 0, 0
	for _, o := range sc.Ops {
		refused += refusals(o)
		closes += closed[o.Name]
		rec.Value(o.Name+" rate", o.PerSecond, "/s")
		keys := make([]string, 0, len(o.ByAnswer))
		for k := range o.ByAnswer {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rec.Value(o.Name+" "+k, float64(o.ByAnswer[k]), "answers")
		}
		if o.ByAnswer["200"] > 0 {
			rec.Value(o.Name+" served median", o.P50.Seconds()*1000, "ms")
		}
		if wrong := o.Wrong - closed[o.Name]; wrong > 0 {
			rec.Wrong(o.Name, fmt.Sprintf("%d answers neither served, refused by a limit, nor a connection the load guard closed", wrong))
		}
	}
	rec.Value(valFloodRefusals, float64(refused), "answers")
	rec.Value(valFloodClosed, float64(closes), "connections")
}

// closedByGuard reports a request failed the way one does whose connection
// the server closed as it was accepted: the end of the stream, or a reset.
func closedByGuard(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}

// recovery measures how long after stopped the listing page has answered
// recoveryStreak times in a row under recoverySlower times median, to the end
// of the last of them. A server that has not within the wait did not
// recover, which is wrong.
func recovery(ctx context.Context, e Env, rec *report.Recorder, c *target.Client, token string, median time.Duration, stopped time.Time) error {
	wait := max(e.hold(recoveryWait), recoveryLeast)
	deadline := stopped.Add(wait)
	streak, requests := 0, 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		began := time.Now()
		status := 0
		err := c.Do(ctx, "probe", http.MethodGet, "/api/shares", token, nil, func(r *http.Response) error {
			status = r.StatusCode
			return nil
		})
		requests++
		if err == nil && status == http.StatusOK && time.Since(began) < recoverySlower*median {
			if streak++; streak == recoveryStreak {
				rec.Value(valRecovery, time.Since(stopped).Seconds(), "s")
				rec.Value(valRecoveryRequests, float64(requests), "requests")
				return nil
			}
			continue
		}
		streak = 0
		if time.Now().After(deadline) {
			why := fmt.Sprintf("%d listing requests in a row never succeeded under %s within %s of the flood's end",
				recoveryStreak, recoverySlower*median, wait)
			rec.NotAvailable(valRecovery, why)
			rec.Wrong(valRecovery, "the server did not recover: "+why)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(floodPause):
		}
	}
}
