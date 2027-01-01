package handler

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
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
	left    map[string]workLeftDTO
	missing []string // the queues that were not counted
	at      time.Time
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
// a finding. It is a hint: a queue that could not be counted is named, and the
// others and the rest of my_work stay.
func (h *MCPHandler) workLeft(ctx context.Context, tenantID string, out *myWorkAnswer) {
	queues, informational := leftQueues(), h.includesInformational(ctx, tenantID)
	counts, key := make([]leftCount, 0, len(queues)), ""
	var missing []string
	for _, q := range queues {
		// The page's defaults are written into the arguments, so the list
		// they open has the findings counted here.
		applyListDefault(&q.args, informational)
		spec, caller, err := h.findingQuery(ctx, tenantID, q.args)
		if err != nil {
			h.leftNotCounted(q.name, err)
			missing = append(missing, q.name)
			continue
		}
		// The numbers are kept for the person and for the queues that are
		// counted here, so a refused one is not missing in later answers.
		counts, key = append(counts, leftCount{q, spec, caller}), key+q.name+"|"+leftKey(caller, informational)+"|"
	}
	var a leftAnswer
	if len(counts) > 0 {
		a = h.leftFor(ctx, key, counts)
	}
	if len(a.left) > 0 {
		out.meta["left"] = a.left
	}
	if missing = append(missing, a.missing...); len(missing) > 0 {
		out.meta["left_not_counted"] = missing
	}
}

// leftFor answers the kept numbers, or counts them once for everybody who
// waits for the same ones.
func (h *MCPHandler) leftFor(ctx context.Context, key string, counts []leftCount) leftAnswer {
	if a, ok := h.left.get(key); ok {
		return a
	}
	v, _, _ := h.left.flight.Do(key, func() (any, error) {
		if a, ok := h.left.get(key); ok {
			return a, nil
		}
		// Others wait for the same numbers, so they do not end with this
		// caller; they end with their own time.
		a := h.countLeft(context.WithoutCancel(ctx), counts)
		h.left.keep(key, a)
		return a, nil
	})
	a, _ := v.(leftAnswer)
	return a
}

func (h *MCPHandler) leftNotCounted(queue string, err error) {
	h.logger.Warn("my_work: what is left was not counted", "queue", queue, "error", logger.SanitizeError(err))
}

// countLeft counts each queue. One that was not counted is part of the answer
// and kept with it: asking again at once would only load the database once
// more.
func (h *MCPHandler) countLeft(ctx context.Context, counts []leftCount) leftAnswer {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(h.left.all, workLeftTimeout))
	defer cancel()
	a := leftAnswer{left: make(map[string]workLeftDTO, len(counts))}
	for _, c := range counts {
		d, err := h.countOneLeft(ctx, c)
		if err != nil {
			h.leftNotCounted(c.name, err)
			a.missing = append(a.missing, c.name)
			continue
		}
		a.left[c.name] = d
	}
	a.at = h.left.clock()
	return a
}

func (h *MCPHandler) countOneLeft(ctx context.Context, c leftCount) (d workLeftDTO, err error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(h.left.one, oneLeftTimeout))
	defer cancel()
	n, err := h.findings.CountSpecCapped(ctx, c.caller, c.spec)
	if err != nil {
		return d, err
	}
	d = workLeftDTO{Count: n, AtLeast: n >= vulnerability.FindingCountCap}
	if n > 0 {
		d.List, err = c.args.set()
	}
	return d, err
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
