package sharefs

import (
	"encoding/json"
	"os"
)

// Range is one half-open byte range [Start, End) of a ranged upload. On the
// wire it is the pair [start, end].
type Range struct{ Start, End int64 }

// Len is how many bytes the range covers.
func (r Range) Len() int64 { return r.End - r.Start }

// MarshalJSON writes the range as [start, end].
func (r Range) MarshalJSON() ([]byte, error) { return json.Marshal([2]int64{r.Start, r.End}) }

// UnmarshalJSON reads [start, end].
func (r *Range) UnmarshalJSON(b []byte) error {
	var pair [2]int64
	if err := json.Unmarshal(b, &pair); err != nil {
		return err
	}
	r.Start, r.End = pair[0], pair[1]
	return nil
}

// addRange folds r into have, which is sorted, disjoint and never holds two
// touching ranges, and returns the result in the same form.
func addRange(have []Range, r Range) []Range {
	if r.Len() <= 0 {
		return have
	}
	out := make([]Range, 0, len(have)+1)
	i := 0
	for ; i < len(have) && have[i].End < r.Start; i++ {
		out = append(out, have[i])
	}
	for ; i < len(have) && have[i].Start <= r.End; i++ {
		r.Start = min(r.Start, have[i].Start)
		r.End = max(r.End, have[i].End)
	}
	out = append(out, r)
	return append(out, have[i:]...)
}

// missingRanges is [0, total) minus have. Never nil, so an upload with
// nothing missing writes [] on the wire, not null.
func missingRanges(have []Range, total int64) []Range {
	out := []Range{}
	at := int64(0)
	for _, h := range have {
		if h.Start > at {
			out = append(out, Range{at, min(h.Start, total)})
		}
		at = max(at, h.End)
	}
	if at < total {
		out = append(out, Range{at, total})
	}
	return out
}

func receivedBytes(have []Range) (n int64) {
	for _, h := range have {
		n += h.Len()
	}
	return n
}

// contiguousPrefix is how many bytes from 0 are staged with no gap: where a
// sequential reader of the part could carry on from.
func contiguousPrefix(have []Range) int64 {
	if len(have) > 0 && have[0].Start == 0 {
		return have[0].End
	}
	return 0
}

// RangeState is where a ranged upload stands.
type RangeState struct {
	Total    int64
	Received int64
	Prefix   int64
	Missing  []Range
	Complete bool
}

func stateOf(st rangesState) RangeState {
	m := missingRanges(st.Have, st.Total)
	return RangeState{Total: st.Total, Received: receivedBytes(st.Have),
		Prefix: contiguousPrefix(st.Have), Missing: m, Complete: len(m) == 0}
}

// rangesState is the <part>.ranges sidecar of a ranged upload: the total its
// session declared and the ranges whose bytes are synced into the part. A
// range is added only after its bytes are synced, so the sidecar never
// claims a byte the part may not hold. The sidecar is replaced by rename
// without an fsync of its own: a power cut can lose the newest ranges, which
// the client then sends again.
type rangesState struct {
	Total int64   `json:"total"`
	Have  []Range `json:"have"`
}

func readRanges(r *os.Root, rel string) (rangesState, bool) {
	data, err := r.ReadFile(partRel(rel) + partRangesExt)
	if err != nil {
		return rangesState{}, false
	}
	var st rangesState
	if json.Unmarshal(data, &st) != nil || st.Total <= 0 {
		return rangesState{}, false
	}
	return st, true
}

func writeRanges(r *os.Root, rel string, st rangesState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeAtomic(r, partRel(rel)+partRangesExt, data)
}
