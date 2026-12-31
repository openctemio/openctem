package handler

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// workLeftTimeout bounds the counts of left together: they are a hint, and the
// rest of my_work does not wait for them.
const workLeftTimeout = 3 * time.Second

// oneLeftTimeout keeps one slow count from taking the time of the others.
const oneLeftTimeout = 1500 * time.Millisecond

// workLeftKept is how long the numbers of a person are answered again. A burst
// of calls then costs one set of counts.
const workLeftKept = 30 * time.Second

// workLeftPeople bounds how many people's numbers are kept.
const workLeftPeople = 2000

// leftQueue is one count of left: findings that wait for a next step nobody
// has taken.
type leftQueue struct {
	name string
	args findingListArgs
}

func leftQueues() []leftQueue {
	no := false
	// What an AI may not answer for is nobody's next check: without this an
	// application that works through a queue never comes to its end.
	takesResult := vulnerability.FieldTakesAIResult + "=true"
	return []leftQueue{
		{"confirmed_no_owner", findingListArgs{Status: string(vulnerability.FindingStatusConfirmed), Filter: "no_owner=true"}},
		{"fix_reported_not_checked", findingListArgs{Status: string(vulnerability.FindingStatusFixApplied), AIChecked: &no, Filter: takesResult}},
		{"new_not_checked", findingListArgs{Status: string(vulnerability.FindingStatusNew), AIChecked: &no, Filter: takesResult}},
		{"waiting_for_input", findingListArgs{State: vulnerability.FindingLensOpen,
			Filter: "ai_result:" + string(vulnerability.AIResultNeedsPerson) + "," + string(vulnerability.AIResultNotEnoughData)}},
	}
}

// workLeftDTO is how many findings wait, and the arguments of list_findings
// that list exactly them.
type workLeftDTO struct {
	Count int64 `json:"count"`
	// AtLeast: counting stopped, there may be more.
	AtLeast bool           `json:"at_least,omitempty"`
	List    map[string]any `json:"list_findings,omitempty"`
}

// leftAnswer is left of one person. It is kept and answered again, so nobody
// changes it.
type leftAnswer struct {
	left map[string]workLeftDTO
	late []string
	at   time.Time
}

// leftCounts keeps the numbers of a person for workLeftKept and counts one set
// at a time for each. The zero value works.
type leftCounts struct {
	flight singleflight.Group
	mu     sync.Mutex
	kept   map[string]leftAnswer

	now      func() time.Time // nil: time.Now (tests)
	one, all time.Duration    // 0: oneLeftTimeout, workLeftTimeout (tests)
}

// leftKey is everything the numbers depend on: the organization, the person
// and what this sign-in lets them see. A role or a scope that changes while
// numbers are kept shows in them after workLeftKept, not in any list. %#v keeps
// "no limit" (nil) apart from "no level allowed" (empty).
func leftKey(c finding.FilterCaller, informational bool) string {
	return fmt.Sprintf("%s|%s|%t|%t|%#v|%t|%t", c.TenantID, c.UserID, c.IsAdmin, c.APIKey, c.PentestAIAllowTLP, c.Fields != nil, informational)
}

func (l *leftCounts) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func (l *leftCounts) get(key string) (leftAnswer, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.kept[key]
	return a, ok && l.clock().Sub(a.at) < workLeftKept
}

func (l *leftCounts) keep(key string, a leftAnswer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.kept == nil {
		l.kept = map[string]leftAnswer{}
	}
	if len(l.kept) >= workLeftPeople {
		maps.DeleteFunc(l.kept, func(_ string, o leftAnswer) bool { return a.at.Sub(o.at) >= workLeftKept })
	}
	if len(l.kept) < workLeftPeople {
		l.kept[key] = a
	}
}

// leftCount is a queue ready to be counted.
type leftCount struct {
	leftQueue
	spec   *filterspec.Spec
	caller finding.FilterCaller
}

// workLeft adds left: what nobody took further, among all the findings the
// person sees and not only their own. It holds counts and filters, no text of
// a finding. A count that did not come in time is named; the others stay.
func (h *MCPHandler) workLeft(ctx context.Context, tenantID string, out *myWorkAnswer) error {
	queues, informational := leftQueues(), h.includesInformational(ctx, tenantID)
	counts, key := make([]leftCount, 0, len(queues)), ""
	for _, q := range queues {
		// The page's defaults are written into the arguments, so the list
		// they open has the findings counted here.
		applyListDefault(&q.args, informational)
		spec, caller, err := h.findingQuery(ctx, tenantID, q.args)
		if err != nil {
			return err
		}
		counts, key = append(counts, leftCount{q, spec, caller}), leftKey(caller, informational)
	}
	a, ok := h.left.get(key)
	if !ok {
		v, err, _ := h.left.flight.Do(key, func() (any, error) {
			if a, ok := h.left.get(key); ok {
				return a, nil
			}
			// Others wait for the same numbers, so they do not end with
			// this caller; they end with their own time.
			a, err := h.countLeft(context.WithoutCancel(ctx), counts)
			if err == nil {
				h.left.keep(key, a)
			}
			return a, err
		})
		if err != nil {
			return err
		}
		a, _ = v.(leftAnswer)
	}
	if len(a.left) > 0 {
		out.meta["left"] = a.left
	}
	if len(a.late) > 0 {
		out.meta["left_not_counted"] = a.late
	}
	return nil
}

// countLeft counts each queue. A late one is part of the answer and kept with
// it: asking again at once would only load the database once more.
func (h *MCPHandler) countLeft(ctx context.Context, counts []leftCount) (leftAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(h.left.all, workLeftTimeout))
	defer cancel()
	a := leftAnswer{left: make(map[string]workLeftDTO, len(counts))}
	for _, c := range counts {
		n, late, err := h.countOneLeft(ctx, c)
		if err != nil {
			return leftAnswer{}, err
		}
		if late {
			a.late = append(a.late, c.name)
			continue
		}
		d := workLeftDTO{Count: n, AtLeast: n >= vulnerability.FindingCountCap}
		if n > 0 {
			if d.List, err = c.args.set(); err != nil {
				return leftAnswer{}, err
			}
		}
		a.left[c.name] = d
	}
	a.at = h.left.clock()
	return a, nil
}

// countOneLeft reports late when the time of the count is over. A read that
// was cut off on the way to the count may return any error, so the clock
// decides and not the error.
func (h *MCPHandler) countOneLeft(ctx context.Context, c leftCount) (n int64, late bool, _ error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(h.left.one, oneLeftTimeout))
	defer cancel()
	n, err := h.findings.CountSpecCapped(ctx, c.caller, c.spec)
	if err == nil {
		return n, false, nil
	}
	if ctx.Err() != nil || errors.Is(err, vulnerability.ErrFindingCountTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return 0, true, nil
	}
	return 0, false, err
}

// set are the filters of the arguments that say something, by their names in
// the call.
func (a findingListArgs) set() (map[string]any, error) {
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	maps.DeleteFunc(m, func(_ string, v any) bool { return v == nil || v == "" || v == float64(0) })
	return m, nil
}
