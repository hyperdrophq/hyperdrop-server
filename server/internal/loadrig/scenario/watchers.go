package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/loadrig/report"
	"hyperdrop/server/internal/loadrig/target"
)

var watchersScenario = Scenario{
	Name: "watchers",
	About: "A team's apps each holding the share watch, one account each: 1,000 and 5,000 watchers (or every " +
		"account the volume has but one, when it has fewer), first all from one address, as an office behind one " +
		"public address, then " + strconv.Itoa(watchersPerHome) + " to an address, as many homes and small offices. " +
		"Each watcher asks as the app does (a first watch that answers the upload-progress cursor, then the held " +
		"one) and stops at a refusal. While they are held, the remaining account uploads files into one share, " +
		"reads its listing page and opens public share pages from the address of the first watchers, and a watch " +
		"of its own, from another address when there is one, measures how long after each upload it is answered. " +
		"The same traffic runs first with no watcher held. It records how many watchers each limit refused, the " +
		"server's memory and processor time, and every answer the traffic got.",
	Run: watchers,
}

// watcherSteps are the numbers of watchers held at once.
var watcherSteps = []int{1000, 5000}

const (
	// watchersPerHome is how many watchers share an address when they come
	// from many.
	watchersPerHome = 8
	// watcherRampRate is how many watchers start a second.
	watcherRampRate = 1000
	// watcherSettle is how long after the last watcher started the held ones
	// are counted: a refusal answers at once.
	watcherSettle = 3 * time.Second
	// watcherTraffic is how long the traffic runs; the ramp, the settle and
	// the traffic together stay under the server's 50 s park, so no held
	// watch is answered by its timeout meanwhile.
	watcherTraffic = 15 * time.Second
	// watcherReaders is how many goroutines read pages beside the uploader.
	watcherReaders = 3
	// watcherPages is how many public shares the readers open in turn.
	watcherPages = 8
	// watcherFiles is how many files the uploader's share is reserved for.
	watcherFiles = 5000
	// watcherRefusedPause is how long a worker of the traffic waits after a
	// refusal, so a refused request is not repeated at the network's pace.
	watcherRefusedPause = 250 * time.Millisecond
	// watcherPause lets the server let go of a step's watchers before the
	// next one starts.
	watcherPause = 3 * time.Second
)

// Modes of a step.
const (
	modeOneAddress = "one address"
	modeSpread     = "8 to an address"
)

func watcherLabel(n int, mode string) string {
	if n == 0 {
		return "no watchers"
	}
	return fmt.Sprintf("%d watchers, %s", n, mode)
}

// The ops and values of a step labelled l.
func opWatcherUpload(l string) string   { return "upload a file, " + l }
func opWatcherListing(l string) string  { return "listing page, " + l }
func opWatcherPage(l string) string     { return "public share page, " + l }
func opWatcherAnswered(l string) string { return "own watch answered after an upload, " + l }
func valWatchersHeld(l string) string   { return "watchers held, " + l }
func valWatchersRefused(l, why string) string {
	return "watchers refused " + why + ", " + l
}
func valWatcherMemory(l string) string    { return "server memory, " + l }
func valWatcherPerHeld(l string) string   { return "server memory per held watcher, " + l }
func valWatcherCPU(l string) string       { return "server processor use during the traffic, " + l }
func valWatcherAddresses(l string) string { return "source addresses, " + l }

// Why a watcher stopped, as the values name it.
const (
	whyTooMany = "too-many-watchers"
	whyBusy    = "busy"
	whyClosed  = "with a closed connection"
	whyOther   = "otherwise"
)

func valWatchersWaiting(l string) string { return "watchers still waiting for an answer, " + l }

// watcherWork is what a step's traffic needs.
type watcherWork struct {
	token  string
	share  string
	pages  []string
	cursor string
	// uploaded is how many files the share holds; only the uploader moves it.
	uploaded int
	// own is the uploading account's own watch, from probeAddr.
	probeAddr net.IP
}

func watchers(ctx context.Context, e Env, rec *report.Recorder) error {
	if len(e.Volume.Accounts) < 2 {
		return Skip("the volume's manifest carries fewer than two accounts")
	}
	probe := e.probe()
	defer probe.Close()
	ui, token, err := quotaFree(ctx, e, probe)
	if err != nil {
		return err
	}
	share, err := createShare(ctx, probe, "probe", token, reserved("loadrig watchers", watcherFiles))
	if err != nil || share == "" {
		return createFailed("the share the uploads go into", err)
	}
	var pages []string
	for _, s := range visitorSample(e.Plan, watcherPages) {
		pages = append(pages, s.ID)
	}
	if len(pages) == 0 {
		return Skip("the plan holds no share a visitor can open")
	}
	cursor, err := headCursor(ctx, probe, token)
	if err != nil {
		return err
	}
	var tokens []string
	for i, a := range e.Volume.Accounts {
		if i != ui && a.Token != "" {
			tokens = append(tokens, a.Token)
		}
	}
	w := &watcherWork{token: token, share: share, pages: pages, cursor: cursor}
	if len(e.Sources) > 1 {
		w.probeAddr = e.Sources[1]
	}
	one := net.IP(nil)
	if len(e.Sources) > 0 {
		one = e.Sources[0]
	}

	if err := watcherStep(ctx, e, rec, w, nil, []net.IP{one}, watcherLabel(0, "")); err != nil {
		return err
	}
	steps := watcherSteps
	if len(tokens) < steps[0] {
		steps = []int{len(tokens)}
	}
	for _, n := range steps {
		if n > len(tokens) {
			rec.NotAvailable(valWatchersHeld(watcherLabel(n, modeOneAddress)),
				fmt.Sprintf("the volume has %d accounts that can watch", len(tokens)))
			continue
		}
		if err := watcherStep(ctx, e, rec, w, tokens[:n], []net.IP{one}, watcherLabel(n, modeOneAddress)); err != nil {
			return err
		}
		want := (n + watchersPerHome - 1) / watchersPerHome
		spread := target.SpreadAddrs(want)
		if len(spread) < want {
			rec.NotAvailable(valWatchersHeld(watcherLabel(n, modeSpread)),
				fmt.Sprintf("%d loopback addresses in 127.1.0.0/16 bind here, %d wanted (Linux binds them all)", len(spread), want))
			continue
		}
		if err := watcherStep(ctx, e, rec, w, tokens[:n], spread, watcherLabel(n, modeSpread)); err != nil {
			return err
		}
	}
	return nil
}

// watcherStep holds a watcher on every token of tokens, watcher i leaving
// from addrs[i/perAddress], and once they are counted runs the traffic from
// addrs[0] while they hold.
func watcherStep(ctx context.Context, e Env, rec *report.Recorder, w *watcherWork, tokens []string, addrs []net.IP, label string) error {
	n := len(tokens)
	perAddress := max(1, (n+len(addrs)-1)/len(addrs))
	if n > 0 {
		rec.Value(valWatcherAddresses(label), float64(len(addrs)), "addresses")
	}
	memBefore, _, memOK := e.Target.Memory()

	hold, release := context.WithCancel(ctx)
	defer release()
	var parked atomic.Int64
	var refused sync.Map // why -> *atomic.Int64
	count := func(why string) {
		v, _ := refused.LoadOrStore(why, new(atomic.Int64))
		v.(*atomic.Int64).Add(1)
	}
	var wg sync.WaitGroup
	began := time.Now()
	for i, tok := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			at := began.Add(time.Duration(i) * time.Second / watcherRampRate)
			select {
			case <-hold.Done():
				return
			case <-time.After(time.Until(at)):
			}
			c := target.NewClient(e.Target, report.NewRecorder(), addrs[min(i/perAddress, len(addrs)-1)])
			defer c.Close()
			if why := holdWatch(hold, c, tok, w.cursor, &parked); why != "" {
				count(why)
			}
		}()
	}
	if n > 0 {
		ramp := time.Duration(n) * time.Second / watcherRampRate
		if !sleepCtx(ctx, time.Until(began.Add(ramp+watcherSettle))) {
			return ctx.Err()
		}
		held := parked.Load()
		rec.Value(valWatchersHeld(label), float64(held), "watchers")
		stopped := int64(0)
		for _, why := range []string{whyTooMany, whyBusy, whyClosed, whyOther} {
			got := int64(0)
			if v, ok := refused.Load(why); ok {
				got = v.(*atomic.Int64).Load()
			}
			stopped += got
			rec.Value(valWatchersRefused(label, why), float64(got), "watchers")
		}
		// The rest have sent a watch the server has not answered, or not
		// connected yet.
		rec.Value(valWatchersWaiting(label), float64(int64(n)-held-stopped), "watchers")
	}
	if memNow, _, ok := e.Target.Memory(); ok && memOK {
		rec.Value(valWatcherMemory(label), float64(memNow)/(1<<20), "MiB")
		if held := parked.Load(); held == int64(n) && held > 0 && memNow > memBefore {
			rec.Value(valWatcherPerHeld(label), float64(memNow-memBefore)/float64(held)/1024, "KiB")
		}
	}

	cpuBefore, cpuOK := e.Target.CPU()
	trafficBegan := time.Now()
	err := watcherTrafficFor(ctx, e, rec, w, addrs[0], label, trafficBegan.Add(e.hold(watcherTraffic)))
	if cpuAfter, ok := e.Target.CPU(); ok && cpuOK {
		rec.Value(valWatcherCPU(label), 100*(cpuAfter-cpuBefore).Seconds()/time.Since(trafficBegan).Seconds(), "% of one core")
	}
	release()
	wg.Wait()
	if err != nil {
		return err
	}
	if n > 0 && !sleepCtx(ctx, watcherPause) {
		return ctx.Err()
	}
	return nil
}

// holdWatch asks as the app does until hold ends: a first watch from cursor
// with no progress cursor, which answers at once with one, then watches that
// park until something of the account's moves. It answers why a limit
// stopped it, or "" when it held until the end. parked counts the watches
// sent and not yet answered.
func holdWatch(hold context.Context, c *target.Client, token, cursor string, parked *atomic.Int64) string {
	progress, first := "", true
	for {
		if !first {
			parked.Add(1)
		}
		ans, err := watchWith(hold, c, token, cursor, progress)
		if !first {
			parked.Add(-1)
		}
		switch {
		case hold.Err() != nil:
			return ""
		case err != nil:
			if closedByGuard(err) {
				return whyClosed
			}
			return whyOther
		case ans.refused && ans.code == "too-many-watchers":
			return whyTooMany
		case ans.refused && ans.code == "busy":
			return whyBusy
		case ans.refused:
			return whyOther
		}
		first = false
		cursor, progress = ans.Cursor, ans.Progress
	}
}

// progressAnswer is a watch answer with the upload-progress cursor.
type progressAnswer struct {
	watchAnswer
	Progress string `json:"progress"`
}

// watchWith is one watch from cursor and progress, as the app sends it.
func watchWith(ctx context.Context, c *target.Client, token, cursor, progress string) (progressAnswer, error) {
	var a progressAnswer
	err := c.Do(ctx, "watch", http.MethodGet, "/api/shares/watch?since="+url.QueryEscape(cursor)+"&progress="+url.QueryEscape(progress), token, nil, func(r *http.Response) error {
		if refusedByLimit(r) {
			var body struct {
				Code string `json:"code"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			a.refused, a.code = true, body.Code
			return nil
		}
		return decodeOK(r, &a)
	})
	return a, err
}

// watcherTrafficFor runs until end from addr: one uploader putting a file at
// a time into w's share, readers reading the listing page and opening the
// public pages in turn, and the uploading account's own watch, which records
// how long after each upload it is answered. A request under way at end runs
// to its answer; the own watch is let go at end.
func watcherTrafficFor(ctx context.Context, e Env, rec *report.Recorder, w *watcherWork, addr net.IP, label string, end time.Time) error {
	var uploaded atomic.Int64 // UnixNano of the oldest upload the own watch has not answered, 0 for none
	tctx, stop := context.WithDeadline(ctx, end)
	defer stop()
	var wg sync.WaitGroup
	errs := make([]error, 2+watcherReaders)
	wg.Add(1)
	go func() {
		defer wg.Done()
		c := target.NewClient(e.Target, rec, addr)
		defer c.Close()
		op := opWatcherUpload(label)
		errs[0] = repeat(ctx, e, until(end), func() error {
			f := w.uploaded + 1
			if f > watcherFiles {
				return nil
			}
			ok, err := putFile(ctx, c, op, w.token, w.share, fileRel(f), f)
			if ok {
				w.uploaded = f
				uploaded.CompareAndSwap(0, time.Now().UnixNano())
			} else if err == nil {
				sleepCtx(ctx, watcherRefusedPause)
			}
			return err
		})
	}()
	for r := range watcherReaders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := target.NewClient(e.Target, rec, addr)
			defer c.Close()
			k := r
			errs[1+r] = repeat(ctx, e, until(end), func() error {
				k++
				refused := false
				var err error
				if k%(watcherReaders+1) == 0 {
					err = firstPageOrRefused(ctx, c, opWatcherListing(label), w.token, &refused)
				} else {
					err = c.Do(ctx, opWatcherPage(label), http.MethodGet, "/share/"+w.pages[k%len(w.pages)], "", nil, func(r *http.Response) error {
						if refusedByLimit(r) {
							refused = true
							return nil
						}
						if r.StatusCode == http.StatusOK || (r.StatusCode >= 300 && r.StatusCode < 400) {
							return nil
						}
						return fmt.Errorf("answered %d", r.StatusCode)
					})
				}
				if refused {
					sleepCtx(ctx, watcherRefusedPause)
				}
				return err
			})
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs[1+watcherReaders] = ownWatch(tctx, e, rec, w, label, &uploaded)
	}()
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// firstPageOrRefused is firstPage that takes a refusal by the server's
// limits as an answer, and says so in refused.
func firstPageOrRefused(ctx context.Context, c *target.Client, op, token string, refused *bool) error {
	return c.Do(ctx, op, http.MethodGet, "/api/shares", token, nil, func(r *http.Response) error {
		if refusedByLimit(r) {
			*refused = true
			return nil
		}
		p, err := readListPage(r)
		if err != nil {
			return err
		}
		return p.within(1 << 20)
	})
}

// ownWatch holds the uploading account's watch until ctx ends and records,
// for each answer that reports a change, how long after the oldest upload it
// had not reported it was answered. A refusal is recorded and stops it.
func ownWatch(ctx context.Context, e Env, rec *report.Recorder, w *watcherWork, label string, uploaded *atomic.Int64) error {
	c := target.NewClient(e.Target, report.NewRecorder(), w.probeAddr)
	defer c.Close()
	op := opWatcherAnswered(label)
	cursor, progress := w.cursor, ""
	for {
		ans, err := watchWith(ctx, c, w.token, cursor, progress)
		at := time.Now()
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			rec.Fail(op, err)
			return nil
		case ans.refused:
			code := ans.code
			if code == "" {
				code = "refused"
			}
			status := http.StatusTooManyRequests
			if code == "busy" {
				status = http.StatusServiceUnavailable
			}
			rec.Observe(op, 0, status, code)
			return nil
		}
		if ans.Changed {
			if since := uploaded.Swap(0); since != 0 {
				rec.Observe(op, at.Sub(time.Unix(0, since)), http.StatusOK, "")
			}
		}
		cursor, progress = ans.Cursor, ans.Progress
	}
}

// sleepCtx waits d, or answers false when ctx ends first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
