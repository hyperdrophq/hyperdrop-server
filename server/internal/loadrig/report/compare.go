package report

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"
)

type number struct {
	text string
	v    float64
	ok   bool
}

type row struct {
	key  string
	nums map[int]number
}

// Compare prints every number of both runs side by side with the change in percent.
// A number present in one run only shows "-" for the other. It states no verdict.
func Compare(before, after Run, w io.Writer) {
	var rows []*row
	index := map[string]*row{}
	add := func(side int, key string, n number) {
		r := index[key]
		if r == nil {
			r = &row{key: key, nums: map[int]number{}}
			index[key] = r
			rows = append(rows, r)
		}
		r.nums[side] = n
	}
	for side, run := range []Run{before, after} {
		for _, sc := range run.Scenarios {
			if sc.Skipped != "" || sc.Failed != "" {
				continue
			}
			for _, o := range sc.Ops {
				p := sc.Name + " / " + o.Name + " "
				add(side, p+"count", number{fmt.Sprint(o.Count), float64(o.Count), true})
				add(side, p+"wrong", number{fmt.Sprint(o.Wrong), float64(o.Wrong), true})
				add(side, p+"per s", number{sig3(o.PerSecond), o.PerSecond, true})
				for _, d := range []struct {
					n string
					v time.Duration
				}{{"p50", o.P50}, {"p95", o.P95}, {"p99", o.P99}, {"max", o.Max}} {
					add(side, p+d.n, number{fmtDur(d.v), float64(d.v), true})
				}
			}
			for _, v := range sc.Values {
				key := sc.Name + " / " + v.Name
				if v.NotAvailable != "" {
					add(side, key, number{text: "n/a"})
					continue
				}
				add(side, key, number{fmtValue(v), v.V, true})
			}
		}
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "number\tbefore (%s)\tafter (%s)\tchange\n", before.At.UTC().Format(time.RFC3339), after.At.UTC().Format(time.RFC3339))
	for _, r := range rows {
		b, hasB := r.nums[0]
		a, hasA := r.nums[1]
		bt, at, ch := "-", "-", "-"
		if hasB {
			bt = b.text
		}
		if hasA {
			at = a.text
		}
		if hasB && hasA && b.ok && a.ok && b.v != 0 {
			ch = fmt.Sprintf("%+.1f%%", (a.v-b.v)/b.v*100)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.key, bt, at, ch)
	}
	tw.Flush()
}
