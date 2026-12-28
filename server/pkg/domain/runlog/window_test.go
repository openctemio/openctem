package runlog

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestWindowJob_Touches(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	h := func(n int) *time.Time { x := base.Add(time.Duration(n) * time.Hour); return &x }
	for _, c := range []struct {
		name          string
		job           WindowJob
		from, to      int
		held, earlier bool
	}{
		{"ended in the window", WindowJob{Claimed: h(0), Ended: h(2)}, 1, 5, true, false},
		{"ended before it", WindowJob{Claimed: h(0), Ended: h(2)}, 3, 5, false, false},
		{"ended as it starts", WindowJob{Claimed: h(0), Ended: h(2)}, 2, 5, true, false},
		{"taken after it", WindowJob{Claimed: h(6), Ended: h(7)}, 1, 5, false, false},
		{"no sensor took it", WindowJob{Created: *h(0)}, 1, 5, false, false},
		{"still running", WindowJob{Claimed: h(0), Running: true}, 900, 901, true, false},
		{"lost, within three days", WindowJob{Claimed: h(0)}, 72, 80, true, false},
		{"lost, later", WindowJob{Claimed: h(0)}, 73, 80, false, false},
		{"given back, not taken again", WindowJob{Created: *h(0), Earlier: true}, 1, 5, false, true},
		{"given back, a window before the job", WindowJob{Created: *h(6), Earlier: true}, 1, 5, false, false},
		{"given back, taken again after the window", WindowJob{Created: *h(0), Claimed: h(6), Ended: h(7), Earlier: true}, 1, 5, false, true},
		{"given back, a window after the second claim", WindowJob{Created: *h(0), Claimed: h(2), Ended: h(3), Earlier: true}, 4, 5, false, false},
		{"given back, both claims in it", WindowJob{Created: *h(0), Claimed: h(2), Ended: h(3), Earlier: true}, 1, 5, true, true},
	} {
		from, to := *h(c.from), *h(c.to)
		if c.job.Held(from, to) != c.held || c.job.HadEarlier(from, to) != c.earlier || c.job.Touches(from, to) != (c.held || c.earlier) {
			t.Errorf("%s: held %v, earlier %v", c.name, c.job.Held(from, to), c.job.HadEarlier(from, to))
		}
	}
}

func TestWindowJob_Count(t *testing.T) {
	from, to := time.Unix(1_800_000_000, 0), time.Unix(1_800_003_600, 0)
	host := Query{Host: "a.example.com", From: from, To: to}
	addr := Query{Addr: netip.MustParseAddr("192.0.2.9"), From: from, To: to}
	full := WindowJob{Claimed: &from, Ended: &to}
	mark := func(set func(*WindowJob)) WindowJob { j := full; set(&j); return j }
	for _, c := range []struct {
		name         string
		job          WindowJob
		byHost, addr ToolCoverage
	}{
		{"recorded in full", full, ToolCoverage{Tasks: 1}, ToolCoverage{Tasks: 1}},
		{"no run log", mark(func(j *WindowJob) { j.Unrecorded, j.UnknownSource = true, true }), ToolCoverage{Tasks: 1, Unrecorded: 1}, ToolCoverage{Tasks: 1, Unrecorded: 1}},
		{"a host without its address", mark(func(j *WindowJob) { j.AddrsPartial = true }), ToolCoverage{Tasks: 1}, ToolCoverage{Tasks: 1, Unrecorded: 1}},
		{"its own address is not known", mark(func(j *WindowJob) { j.UnknownSource = true }), ToolCoverage{Tasks: 1}, ToolCoverage{Tasks: 1, UnknownSource: 1}},
		{"a sensor had it before", mark(func(j *WindowJob) { j.Earlier = true }), ToolCoverage{Tasks: 1, Unrecorded: 1}, ToolCoverage{Tasks: 1, Unrecorded: 1}},
		{"taken as the window ends", WindowJob{Claimed: &to, Ended: &to, Unrecorded: true}, ToolCoverage{Tasks: 1, Unrecorded: 1}, ToolCoverage{Tasks: 1, Unrecorded: 1}},
		{"no sensor took it", WindowJob{Created: from, Unrecorded: true}, ToolCoverage{}, ToolCoverage{}},
	} {
		var h, a ToolCoverage
		c.job.Count(host, &h)
		c.job.Count(addr, &a)
		if h != c.byHost || a != c.addr {
			t.Errorf("%s: by host %+v, by address %+v", c.name, h, a)
		}
	}
}

// The merged spans are touched by exactly the jobs that touch a question.
func TestSpans(t *testing.T) {
	r, base := rand.New(rand.NewPCG(679, 2)), time.Unix(1_800_000_000, 0)
	at := func(h int) time.Time { return base.Add(time.Duration(h) * time.Hour) }
	touched := 0
	for range 5000 {
		qs := make([]Query, 1+r.IntN(5))
		for i := range qs {
			from := r.IntN(400)
			qs[i] = Query{From: at(from), To: at(from + 1 + r.IntN(20))}
		}
		spans := MergeSpans(qs)
		hours := map[int]bool{}
		for _, q := range qs {
			for h := q.From; h.Before(q.To); h = h.Add(time.Hour) {
				hours[int(h.Sub(base)/time.Hour)] = true
			}
		}
		if spans.Total() != time.Duration(len(hours))*time.Hour {
			t.Fatalf("%v cover %v, want %d hours", qs, spans.Total(), len(hours))
		}
		j := WindowJob{Created: at(r.IntN(400)), Earlier: r.IntN(3) == 0}
		if r.IntN(5) > 0 {
			c := j.Created.Add(time.Duration(r.IntN(30)) * time.Hour)
			e := c.Add(time.Duration(r.IntN(30)) * time.Hour)
			if j.Claimed = &c; r.IntN(4) > 0 {
				j.Ended = &e
			} else {
				j.Running = r.IntN(2) == 0
			}
		}
		want := slices.ContainsFunc(qs, func(q Query) bool { return j.Touches(q.From, q.To) })
		if spans.TouchedBy(j) != want {
			t.Fatalf("%+v in %v: %v, want %v", j, qs, !want, want)
		}
		if want {
			touched++
		}
	}
	if touched < 500 || touched > 4500 {
		t.Errorf("%d of 5000 touched", touched)
	}
}

func TestNewestFirst(t *testing.T) {
	at := func(s int64) *time.Time { x := time.Unix(s, 0); return &x }
	a, b, c, d := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	if b.String() < a.String() {
		a, b = b, a
	}
	jobs := []WindowJob{{ID: b, Claimed: at(5)}, {ID: c, Created: *at(9)}, {ID: a, Claimed: at(5)}, {ID: d, Created: *at(1), Claimed: at(7)}}
	NewestFirst(jobs)
	if got := []shared.ID{jobs[0].ID, jobs[1].ID, jobs[2].ID, jobs[3].ID}; !slices.Equal(got, []shared.ID{c, d, a, b}) {
		t.Errorf("order %v", got)
	}
}
