package runlog

import (
	"cmp"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// lostEnd is how long after its claim a job that ended without an end time is
// read as running: a scan runs for at most a day.
const lostEnd = 3 * 24 * time.Hour

// WindowJob is a job a sensor had, or may have had, in a span of time, and how
// completely it is recorded.
type WindowJob struct {
	ID   shared.ID
	Tool string
	// Size is the stored size of its payload, in bytes.
	Size    int64
	Created time.Time
	// Claimed is when the sensor it shows took it; nil while no sensor has it.
	Claimed, Ended *time.Time
	// Running: a sensor has it now.
	Running bool
	// Earlier: a sensor had it before the claim it shows, at a time that is not
	// known, and may have sent requests.
	Earlier bool
	// Unrecorded: it has no run log, or one that does not say every host.
	// AddrsPartial: the log lacks addresses of a host. UnknownSource: it does not
	// say which address the task left from.
	Unrecorded, AddrsPartial, UnknownSource bool
	// Hidden: the reader may not see it; only its times are filled in.
	Hidden bool
}

// Held reports whether the claim the job shows was between from and to.
func (j WindowJob) Held(from, to time.Time) bool {
	switch {
	case j.Claimed == nil || j.Claimed.After(to):
		return false
	case j.Ended != nil:
		return !j.Ended.Before(from)
	case j.Running:
		return true
	}
	return !j.Claimed.Add(lostEnd).Before(from)
}

// HadEarlier reports whether an earlier claim may have been between from and to.
func (j WindowJob) HadEarlier(from, to time.Time) bool {
	if !j.Earlier || j.Created.After(to) {
		return false
	}
	last := j.Claimed
	if last == nil {
		last = j.Ended
	}
	return last == nil || !last.Before(from)
}

// Touches reports whether a sensor had the job, or may have had it, between
// from and to.
func (j WindowJob) Touches(from, to time.Time) bool {
	return j.Held(from, to) || j.HadEarlier(from, to)
}

// Count adds the job to c when it touches q's window. A job that a sensor had
// before and gave back has no full run log: nothing says what that sensor sent.
func (j WindowJob) Count(q Query, c *ToolCoverage) {
	earlier := j.HadEarlier(q.From, q.To)
	if !earlier && !j.Held(q.From, q.To) {
		return
	}
	c.Tasks++
	addr := q.Addr.IsValid()
	switch {
	case earlier || j.Unrecorded || addr && j.AddrsPartial:
		c.Unrecorded++
	case addr && j.UnknownSource:
		c.UnknownSource++
	}
}

// Span is a stretch of time, both ends included.
type Span struct{ From, To time.Time }

// Spans are stretches of time in order, none of which meets another.
type Spans []Span

// MergeSpans are the times the questions ask about.
func MergeSpans(qs []Query) Spans {
	all := make(Spans, len(qs))
	for i, q := range qs {
		all[i] = Span{q.From, q.To}
	}
	slices.SortFunc(all, func(a, b Span) int { return a.From.Compare(b.From) })
	out := Spans{}
	for _, s := range all {
		if n := len(out); n > 0 && !s.From.After(out[n-1].To) {
			if s.To.After(out[n-1].To) {
				out[n-1].To = s.To
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// Total is how much time the spans cover; the time between them does not count.
func (s Spans) Total() time.Duration {
	var d time.Duration
	for _, x := range s {
		d += x.To.Sub(x.From)
	}
	return d
}

// TouchedBy reports whether j touches one of the spans.
func (s Spans) TouchedBy(j WindowJob) bool {
	// Of the spans that end after a claim began, the first is the one it reaches
	// soonest.
	first := func(at time.Time) (Span, bool) {
		i, _ := slices.BinarySearchFunc(s, at, func(x Span, at time.Time) int { return x.To.Compare(at) })
		if i == len(s) {
			return Span{}, false
		}
		return s[i], true
	}
	if j.Claimed != nil {
		if x, ok := first(*j.Claimed); ok && j.Held(x.From, x.To) {
			return true
		}
	}
	x, ok := first(j.Created)
	return ok && j.HadEarlier(x.From, x.To)
}

// NewestFirst sorts jobs by when a sensor took them, or when they were created.
func NewestFirst(jobs []WindowJob) {
	at := func(j WindowJob) time.Time {
		if j.Claimed != nil {
			return *j.Claimed
		}
		return j.Created
	}
	slices.SortFunc(jobs, func(a, b WindowJob) int {
		if c := at(b).Compare(at(a)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID.String(), b.ID.String())
	})
}
