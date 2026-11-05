package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// testGuard is a guard on a reading the test sets.
func testGuard(perAddress int) (*LoadGuard, *MemoryReading) {
	reading := &MemoryReading{Used: 10, Limit: 100, Total: 1 << 30, Available: 900 << 20}
	g := NewLoadGuard(func() MemoryReading { return *reading })
	g.perAddress = perAddress
	g.alwaysServes = 0
	g.setLimit = func(int64) {}
	return g, reading
}

func guardGet(g *LoadGuard, path, addr string) (*httptest.ResponseRecorder, bool) {
	served := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = addr
	w := httptest.NewRecorder()
	g.Wrap(next).ServeHTTP(w, r)
	return w, served
}

func TestTheGuardStandsAsideWithMemoryToSpare(t *testing.T) {
	g, _ := testGuard(10)
	g.Tick()
	if w, served := guardGet(g, "/share/x", "203.0.113.5:1"); !served || w.Code != http.StatusOK {
		t.Fatalf("code %d, served %v", w.Code, served)
	}
}

func TestTheGuardRefusesPastEitherMemoryLine(t *testing.T) {
	for name, set := range map[string]func(*MemoryReading){
		"the Go runtime near its limit": func(m *MemoryReading) { m.Used = 91 },
		"the machine nearly out":        func(m *MemoryReading) { m.Available = 96 << 19 },
	} {
		t.Run(name, func(t *testing.T) {
			g, reading := testGuard(10)
			set(reading)
			g.Tick()
			w, served := guardGet(g, "/share/x", "203.0.113.5:1")
			if served {
				t.Fatal("the request reached the server")
			}
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("code %d", w.Code)
			}
			if got := w.Header().Get("Retry-After"); got != busyRetryAfter {
				t.Errorf("Retry-After %q", got)
			}
			if got := w.Header().Get("Connection"); got != "close" {
				t.Errorf("Connection %q: a refused connection must not stay held", got)
			}
		})
	}
}

// A guard that let go the moment it dipped below its line would flap on every
// request that crossed it.
func TestTheGuardLetsGoOnlyWellBelowItsLine(t *testing.T) {
	g, reading := testGuard(10)
	reading.Used = 91
	g.Tick()
	reading.Used = 88
	g.Tick()
	if _, served := guardGet(g, "/share/x", "203.0.113.5:1"); served {
		t.Fatal("let go just below the line")
	}
	reading.Used = 80
	g.Tick()
	if _, served := guardGet(g, "/share/x", "203.0.113.5:1"); !served {
		t.Fatal("still refusing well below the line")
	}
}

// An unknown reading must not read as a server out of memory: a system with no
// /proc reports zeroes.
func TestAnUnknownMemoryReadingRefusesNothing(t *testing.T) {
	g, reading := testGuard(10)
	*reading = MemoryReading{}
	g.Tick()
	if _, served := guardGet(g, "/share/x", "203.0.113.5:1"); !served {
		t.Fatal("refused on a reading of nothing")
	}
}

// The provisioner, the self-check and a certificate's challenge must reach the
// server whatever its load, or a busy server looks dead and loses its certificate.
func TestTheGuardNeverRefusesHealthOrACertificateChallenge(t *testing.T) {
	g, reading := testGuard(10)
	reading.Used = 95
	g.Tick()
	for _, path := range []string{"/api/health", "/.well-known/acme-challenge/token"} {
		if _, served := guardGet(g, path, "203.0.113.5:1"); !served {
			t.Errorf("%s was refused", path)
		}
	}
}

func TestAnAPIRefusalIsJSONAndAPageRefusalNamesNothing(t *testing.T) {
	g, reading := testGuard(10)
	reading.Used = 95
	g.Tick()
	api, _ := guardGet(g, "/api/shares", "203.0.113.5:1")
	var body struct{ Code, Error string }
	if err := json.Unmarshal(api.Body.Bytes(), &body); err != nil {
		t.Fatalf("%v: %s", err, api.Body)
	}
	if body.Code != "busy" || body.Error == "" {
		t.Errorf("answer %+v", body)
	}
	page, _ := guardGet(g, "/f/somefilekey", "203.0.113.5:1")
	if ct := page.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type %q", ct)
	}
	if !strings.Contains(page.Body.String(), "busy") {
		t.Errorf("the page does not say the server is busy: %s", page.Body)
	}
	if strings.Contains(page.Body.String(), "somefilekey") {
		t.Error("the page names what was asked for")
	}
	if page.Header().Get("Content-Security-Policy") == "" {
		t.Error("the page carries no CSP")
	}
}

// One address holding every goroutine it can open is what takes a small server down,
// whichever route it asks for.
func TestOneAddressHoldsOnlySoManyRequests(t *testing.T) {
	g, _ := testGuard(2)
	release := make(chan struct{})
	var entered, finished sync.WaitGroup
	next := g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered.Done()
		<-release
	}))
	for range 2 {
		entered.Add(1)
		finished.Add(1)
		go func() {
			defer finished.Done()
			r := httptest.NewRequest(http.MethodGet, "/share/x", nil)
			r.RemoteAddr = "[2001:db8:1:2::5]:1"
			next.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	entered.Wait()
	if w, served := guardGet(g, "/share/x", "[2001:db8:1:2::9]:1"); served || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the same /64 went past its limit: code %d", w.Code)
	}
	if _, served := guardGet(g, "/share/x", "[2001:db8:1:3::5]:1"); !served {
		t.Fatal("another /64 was refused")
	}
	close(release)
	finished.Wait()
	if _, served := guardGet(g, "/share/x", "[2001:db8:1:2::9]:1"); !served {
		t.Fatal("still refused once the requests ended")
	}
	if len(g.inFlight) != 0 {
		t.Errorf("addresses left in the guard's map: %v", g.inFlight)
	}
}

// Memory the runtime has freed and not yet handed back is memory it can use again, so
// it must not hold the guard shut after a flood has gone.
func TestFreedHeapDoesNotCountAsUsed(t *testing.T) {
	const size = 128 << 20
	b := make([]byte, size)
	for i := 0; i < size; i += 4096 {
		b[i] = 1
	}
	before := ReadMemory().Used
	runtime.KeepAlive(b)
	b = nil
	runtime.GC()
	if after := ReadMemory().Used; before-after < size/2 {
		t.Errorf("used %d MiB before freeing %d MiB, %d MiB after", before>>20, size>>20, after>>20)
	}
	_ = b
}

// Nothing allocates while everything is refused, so nothing would ever collect what
// the flood left behind: the guard does, at a pace that costs little.
func TestWhileRefusingTheGuardGivesMemoryBack(t *testing.T) {
	g, reading := testGuard(10)
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	gave := 0
	g.giveBack = func() { gave++ }
	g.Tick()
	if gave != 0 {
		t.Fatalf("gave memory back %d times with nothing wrong", gave)
	}
	reading.Used = 95
	g.Tick()
	if gave != 1 {
		t.Fatalf("gave back %d times on starting to refuse", gave)
	}
	g.Tick()
	if gave != 1 {
		t.Fatalf("gave back %d times inside one period", gave)
	}
	now = now.Add(guardGiveBackEvery)
	g.Tick()
	if gave != 2 {
		t.Fatalf("gave back %d times after a period", gave)
	}
	reading.Used = 10
	now = now.Add(guardGiveBackEvery)
	g.Tick()
	if gave != 2 {
		t.Fatalf("gave back %d times with memory clear of the line", gave)
	}
}

// Past the line, garbage may be all that put it there: the guard collects and reads
// again before it refuses anyone.
func TestTheGuardRefusesOnlyWhatACollectionLeaves(t *testing.T) {
	g, reading := testGuard(10)
	reading.Used = 95
	g.giveBack = func() { reading.Used = 40 }
	g.Tick()
	if _, served := guardGet(g, "/share/x", "203.0.113.5:1"); !served {
		t.Fatal("refused over garbage a collection cleared")
	}
}

// On a small machine a percentage of the total says little: a 0.5 GB server hangs with
// a tenth of its memory still free. On a very small one the same absolute floor would
// never clear, so it gives way to a share of the total.
func TestTheMemoryFloorIsAbsoluteOnSmallMachines(t *testing.T) {
	for _, c := range []struct {
		total, stop, resume int64
	}{
		{451 << 20, 96 << 20, 128 << 20},
		{200 << 20, 50 << 20, (200 << 20) / 3},
		{8 << 30, (8 << 30) / 10, (8 << 30) * 15 / 100},
	} {
		if got := availableFloor(c.total); got != c.stop {
			t.Errorf("total %d MiB: refuses below %d MiB, want %d", c.total>>20, got>>20, c.stop>>20)
		}
		if got := availableClear(c.total); got != c.resume {
			t.Errorf("total %d MiB: resumes at %d MiB, want %d", c.total>>20, got>>20, c.resume>>20)
		}
	}
}

// A machine short of memory for reasons of its own must keep serving: refusing the
// few requests this server holds frees nothing and would leave it refusing for good.
func TestAFewRequestsAlwaysRun(t *testing.T) {
	g, reading := testGuard(1000)
	g.alwaysServes = 2
	reading.Used = 95
	g.Tick()
	release := make(chan struct{})
	var entered, finished sync.WaitGroup
	next := g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered.Done()
		<-release
	}))
	for range 2 {
		entered.Add(1)
		finished.Add(1)
		go func() {
			defer finished.Done()
			r := httptest.NewRequest(http.MethodGet, "/share/x", nil)
			r.RemoteAddr = "203.0.113.5:1"
			next.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	entered.Wait()
	if _, served := guardGet(g, "/share/x", "198.51.100.7:1"); served {
		t.Fatal("past the few, the guard still served")
	}
	close(release)
	finished.Wait()
	if _, served := guardGet(g, "/share/x", "198.51.100.7:1"); !served {
		t.Fatal("refused with nothing running")
	}
}

// Past what the machine's memory pays for, the guard refuses without waiting to see the
// memory go: a reading lags, a count does not.
func TestTheServerHoldsOnlyWhatItsMemoryPaysFor(t *testing.T) {
	g, _ := testGuard(1000)
	g.maxRunning = 1
	release := make(chan struct{})
	entered := make(chan struct{})
	done := make(chan struct{})
	next := g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	go func() {
		defer close(done)
		r := httptest.NewRequest(http.MethodGet, "/share/x", nil)
		r.RemoteAddr = "203.0.113.5:1"
		next.ServeHTTP(httptest.NewRecorder(), r)
	}()
	<-entered
	if _, served := guardGet(g, "/share/x", "198.51.100.7:1"); served {
		t.Fatal("went past what memory pays for")
	}
	close(release)
	<-done
	if _, served := guardGet(g, "/share/x", "198.51.100.7:1"); !served {
		t.Fatal("refused with room")
	}
}

func TestRunningRequestsAreWhatFreeMemoryPaysFor(t *testing.T) {
	total := int64(451 << 20)
	free := int64(232 << 20)
	want := int((free - availableClear(total)) / guardBytesPerRequest)
	if got := runningLimit(MemoryReading{Total: total, Available: free}); got != want {
		t.Errorf("got %d, want %d", got, want)
	}
	if got := runningLimit(MemoryReading{}); got != 0 {
		t.Errorf("an unknown machine limits to %d, want none", got)
	}
	if got := runningLimit(MemoryReading{Total: total, Available: 1 << 20}); got != guardAlwaysServes {
		t.Errorf("a machine already short limits to %d, want the %d that always run", got, guardAlwaysServes)
	}
}

// The runtime may not be allowed more than the machine can give it: a limit above what
// is free lets its heap take the whole machine, which then thrashes without ever
// killing anything.
func TestTheMemoryLimitFitsWhatIsFree(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		name string
		r    MemoryReading
		env  int64
		want int64
	}{
		{"a small machine", MemoryReading{Used: 20 * mib, Total: 451 * mib, Available: 232 * mib}, 270 * mib, 156 * mib},
		{"the same under load", MemoryReading{Used: 100 * mib, Total: 451 * mib, Available: 152 * mib}, 270 * mib, 156 * mib},
		{"a limit already lower", MemoryReading{Used: 20 * mib, Total: 451 * mib, Available: 232 * mib}, 100 * mib, 100 * mib},
		{"a machine busy with others", MemoryReading{Used: 20 * mib, Total: 4096 * mib, Available: 100 * mib}, 1 << 62, guardLeastLimit},
		{"nothing to read", MemoryReading{Used: 20 * mib}, 270 * mib, 270 * mib},
	} {
		if got := fittedLimit(c.r, c.env); got != c.want {
			t.Errorf("%s: %d MiB, want %d", c.name, got/mib, c.want/mib)
		}
	}
}

func TestTheGuardRefitsTheLimitNowAndThen(t *testing.T) {
	g, reading := testGuard(10)
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	var set []int64
	g.setLimit = func(n int64) { set = append(set, n) }
	g.envLimit = 1 << 62
	reading.Total, reading.Available, reading.Used = 451<<20, 232<<20, 20<<20
	g.Tick()
	g.Tick()
	if len(set) != 1 {
		t.Fatalf("set the limit %d times in one period", len(set))
	}
	now = now.Add(guardRefitEvery)
	g.Tick()
	if len(set) != 2 {
		t.Fatalf("set the limit %d times after a period", len(set))
	}
}

// A collection only helps when the runtime's own use put the guard past its line: with
// other programs holding the memory it would stop the world each time for nothing.
func TestTheGuardCollectsOnlyForItsOwnUse(t *testing.T) {
	g, reading := testGuard(10)
	gave := 0
	g.giveBack = func() { gave++ }
	reading.Available = 1 << 20
	g.Tick()
	if gave != 0 {
		t.Errorf("collected %d times for a machine short of memory elsewhere", gave)
	}
}

// Free memory falls under load, and a limit that followed it down would refuse every
// page while a queue of zips held all it allowed.
func TestAFloodDoesNotLowerWhatFreeMemoryPaysFor(t *testing.T) {
	g, reading := testGuard(1000)
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	reading.Total, reading.Available = 451<<20, 232<<20
	g.Tick()
	calm := g.maxRunning
	if calm <= guardAlwaysServes {
		t.Fatalf("a calm machine pays for %d", calm)
	}
	reading.Available = 100 << 20
	now = now.Add(guardRefitEvery)
	g.Tick()
	if g.maxRunning != calm {
		t.Errorf("under load the limit went from %d to %d", calm, g.maxRunning)
	}
	reading.Available = 300 << 20
	now = now.Add(guardRefitEvery)
	g.Tick()
	if g.maxRunning <= calm {
		t.Errorf("more free memory left the limit at %d", g.maxRunning)
	}
}
