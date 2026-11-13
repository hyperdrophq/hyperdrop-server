package report

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPercentilesWithinOneBucket(t *testing.T) {
	r := NewRecorder()
	for i := 1; i <= 1000; i++ {
		r.Observe("get", time.Duration(i)*time.Millisecond, 200, "")
	}
	op := r.Scenario("s", time.Second).Ops[0]
	for _, c := range []struct {
		got  time.Duration
		want time.Duration
	}{{op.P50, 500 * time.Millisecond}, {op.P95, 950 * time.Millisecond}, {op.P99, 990 * time.Millisecond}} {
		if math.Abs(float64(c.got-c.want))/float64(c.want) > histGrowth-1 {
			t.Errorf("got %v want %v within one bucket", c.got, c.want)
		}
	}
	if op.Max != time.Second {
		t.Errorf("max %v", op.Max)
	}
}

func TestRefusalIsItsOwnAnswerAndNotWrong(t *testing.T) {
	r := NewRecorder()
	r.Observe("watch", 10*time.Millisecond, 200, "")
	r.Observe("watch", time.Hour, 429, "too-many-watchers")
	r.Observe("watch", time.Hour, 503, "busy")
	op := r.Scenario("s", time.Second).Ops[0]
	if op.ByAnswer["429 too-many-watchers"] != 1 || op.ByAnswer["503 busy"] != 1 || op.ByAnswer["200"] != 1 {
		t.Fatalf("answers %v", op.ByAnswer)
	}
	if op.Wrong != 0 || op.P50 > 20*time.Millisecond || op.Max != 10*time.Millisecond {
		t.Fatalf("wrong %d p50 %v max %v", op.Wrong, op.P50, op.Max)
	}
}

func TestWrongAnswers(t *testing.T) {
	r := NewRecorder()
	r.Observe("a", time.Millisecond, 500, "")
	r.Observe("a", time.Millisecond, 400, "too-many-files")
	r.Fail("a", errors.New("boom"))
	for i := 0; i < 9; i++ {
		r.Wrong("a", "reason "+string(rune('a'+i)))
	}
	r.Wrong("a", "reason a")
	op := r.Scenario("s", time.Second).Ops[0]
	if op.Wrong != 3+10 || len(op.WrongReasons) != 5 {
		t.Fatalf("wrong %d reasons %v", op.Wrong, op.WrongReasons)
	}
	if op.ByAnswer["failed: error"] != 1 {
		t.Fatalf("answers %v", op.ByAnswer)
	}
}

func TestExpectedAnswerIsNotWrong(t *testing.T) {
	r := NewRecorder()
	r.Expect("create", 400, "too-many-files")
	r.Observe("create", 5*time.Millisecond, 400, "too-many-files")
	op := r.Scenario("s", time.Second).Ops[0]
	if op.Wrong != 0 || op.ByAnswer["400 too-many-files"] != 1 || op.P50 == 0 {
		t.Fatalf("%+v", op)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := NewRecorder()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				r.Observe("x", time.Millisecond, 200, "")
			}
		}()
	}
	wg.Wait()
	if c := r.Scenario("s", time.Second).Ops[0].Count; c != 4000 {
		t.Fatalf("count %d", c)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	r := NewRecorder()
	r.Observe("get", time.Millisecond, 200, "")
	r.Value("rss", 12.5, "MiB")
	run := Run{At: time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC), Machine: Machine{OS: "x", Cores: 4},
		Volume:    VolumeInfo{Shares: 3, ByKind: map[string]int{"file": 3}},
		Scenarios: []Scenario{r.Scenario("s", time.Second)}}
	path, err := Save(run, t.TempDir()+"/sub")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var a, b bytes.Buffer
	run.Write(&a)
	got.Write(&b)
	if a.String() != b.String() || !got.At.Equal(run.At) || got.Volume.ByKind["file"] != 3 {
		t.Fatalf("round trip differs:\n%s\n%s", a.String(), b.String())
	}
}

func TestNotAvailablePrintsReasonNotZero(t *testing.T) {
	r := NewRecorder()
	r.NotAvailable("server memory", "server is remote")
	var buf bytes.Buffer
	Run{Scenarios: []Scenario{r.Scenario("mem", time.Second), {Name: "gone", Skipped: "no docker"}}}.Write(&buf)
	out := buf.String()
	if !strings.Contains(out, "server is remote") || strings.Contains(out, "server memory  0") || !strings.Contains(out, "skipped: no docker") {
		t.Fatalf("%s", out)
	}
}

func TestCompare(t *testing.T) {
	mk := func(p95 time.Duration, extra bool) Run {
		r := NewRecorder()
		r.Observe("get", p95, 200, "")
		if extra {
			r.Value("only after", 1, "x")
		}
		return Run{Scenarios: []Scenario{r.Scenario("s", time.Second)}}
	}
	var buf bytes.Buffer
	Compare(mk(100*time.Millisecond, false), mk(125*time.Millisecond, true), &buf)
	out := buf.String()
	if !strings.Contains(out, "+25.0%") {
		t.Fatalf("no change:\n%s", out)
	}
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "only after") {
			line = l
		}
	}
	if !strings.Contains(line, " -  ") || !strings.Contains(line, "1.00 x") {
		t.Fatalf("one-sided row %q", line)
	}
}

func TestSig3(t *testing.T) {
	for in, want := range map[time.Duration]string{1234567: "1.23ms", 999 * time.Microsecond: "999us", 12345 * time.Millisecond: "12.3s"} {
		if got := fmtDur(in); got != want {
			t.Errorf("%v: %s want %s", in, got, want)
		}
	}
}
