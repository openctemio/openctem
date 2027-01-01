package handler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

func leftOf(t *testing.T, fr *fakeFindingReader) map[string]any {
	t.Helper()
	out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
	h := newTestMCPWithPentest(fr, &fakePentestReader{})
	tenant := shared.NewID().String()
	h.workLeft(leftCaller(tenant, shared.NewID().String()), tenant, out)
	if c := fr.gotCountCaller; c.TenantID != tenant || c.IsAdmin || len(c.PentestAIAllowTLP) == 0 {
		t.Errorf("counted as %+v", c)
	}
	if len(out.data) != 0 {
		t.Errorf("left has text of findings: %v", out.data)
	}
	return out.meta
}

func leftCaller(tenant, user string) context.Context {
	ctx := context.WithValue(context.WithValue(context.Background(), middleware.TenantIDKey, tenant), middleware.UserIDKey, user)
	return context.WithValue(ctx, middleware.PermissionsKey, []string{"findings:read"})
}

// slowFindingReader answers a count only when its time is over, with what a
// canceled query looks like when nothing on its way has named it.
type slowFindingReader struct {
	*fakeFindingReader
	calls int
}

func (r *slowFindingReader) CountSpecCapped(ctx context.Context, _ finding.FilterCaller, _ *filterspec.Spec) (int64, error) {
	r.calls++
	<-ctx.Done()
	return 0, errors.New("resolve data scope: pq: canceling statement due to user request (57014)")
}

// A count whose time is over is late, whichever of its reads was cut off.
func TestMyWorkLeftNamesACountWhoseScopeWasLate(t *testing.T) {
	r := &slowFindingReader{fakeFindingReader: &fakeFindingReader{}}
	h := newTestMCPWithPentest(r, &fakePentestReader{})
	h.left.one, h.left.all = 10*time.Millisecond, 30*time.Millisecond
	tenant := shared.NewID().String()
	out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
	h.workLeft(leftCaller(tenant, shared.NewID().String()), tenant, out)
	if late, _ := out.meta["left_not_counted"].([]string); len(late) != len(leftQueues()) || out.meta["left"] != nil {
		t.Errorf("answered %v", out.meta)
	}
}

// The numbers are kept for 30 seconds for the person who asked and nobody
// else, also when one could not be counted.
func TestMyWorkLeftIsKeptForThePerson(t *testing.T) {
	r := &countingFindingReader{fakeFindingReader: &fakeFindingReader{}}
	h := newTestMCPWithPentest(r, &fakePentestReader{})
	now := time.Now()
	h.left.now = func() time.Time { return now }
	tenant, user := shared.NewID().String(), shared.NewID().String()
	counted := func(ctx context.Context, tenant string) int64 {
		t.Helper()
		before := r.calls.Load()
		out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
		h.workLeft(ctx, tenant, out)
		if out.meta["left"] == nil {
			t.Error("no numbers")
		}
		return r.calls.Load() - before
	}
	each := int64(len(leftQueues()))
	if n := counted(leftCaller(tenant, user), tenant); n != each {
		t.Fatalf("first call: %d counts, want %d", n, each)
	}
	if n := counted(leftCaller(tenant, user), tenant); n != 0 {
		t.Errorf("again: %d counts, want none", n)
	}
	other := shared.NewID().String()
	for name, c := range map[string]struct {
		ctx    context.Context
		tenant string
	}{
		"another person":              {leftCaller(tenant, shared.NewID().String()), tenant},
		"another organization":        {leftCaller(other, user), other},
		"the person as administrator": {context.WithValue(leftCaller(tenant, user), middleware.IsAdminKey, true), tenant},
	} {
		if n := counted(c.ctx, c.tenant); n != each {
			t.Errorf("%s: %d counts, want %d", name, n, each)
		}
	}
	now = now.Add(workLeftKept + time.Second)
	if n := counted(leftCaller(tenant, user), tenant); n != each {
		t.Errorf("after the time: %d counts, want %d", n, each)
	}

	// Many calls at once count once.
	now = now.Add(workLeftKept + time.Second)
	before := r.calls.Load()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			h.workLeft(leftCaller(tenant, user), tenant, &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}})
		})
	}
	wg.Wait()
	if n := r.calls.Load() - before; n != each {
		t.Errorf("20 calls at once: %d counts, want %d", n, each)
	}

	broken := &fakeFindingReader{countErrs: []error{errors.New("broken")}}
	h = newTestMCPWithPentest(broken, &fakePentestReader{})
	ctx := leftCaller(tenant, user)
	for range 2 { // the fake has one fault: counting again would answer it
		out := &myWorkAnswer{meta: map[string]any{}}
		h.workLeft(ctx, tenant, out)
		if missing, _ := out.meta["left_not_counted"].([]string); !slices.Equal(missing, []string{"confirmed_no_owner"}) {
			t.Errorf("answered %v", out.meta)
		}
	}
}

type countingFindingReader struct {
	*fakeFindingReader
	calls atomic.Int64
}

func (r *countingFindingReader) CountSpecCapped(context.Context, finding.FilterCaller, *filterspec.Spec) (int64, error) {
	r.calls.Add(1)
	return 1, nil
}

// Counting stops at the cap and says so, and a count that takes too long or
// fails is named and not shown as zero, while the others stay.
func TestMyWorkLeftIsBounded(t *testing.T) {
	fr := &fakeFindingReader{counts: []int64{vulnerability.FindingCountCap, 0, 3, 1}}
	meta := leftOf(t, fr)
	raw, _ := json.Marshal(meta)
	for _, want := range []string{
		`"confirmed_no_owner":{"count":10000,"at_least":true,"list_findings":{`,
		`"fix_reported_not_checked":{"count":0}`,
		`"new_not_checked":{"count":3,"list_findings":{"ai_checked":false,`,
		`"filter":"ai_result:needs_person,not_enough_data"`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %s", want, raw)
		}
	}
	for _, late := range []error{vulnerability.ErrFindingCountTimeout, context.DeadlineExceeded, errors.New("broken")} {
		meta := leftOf(t, &fakeFindingReader{counts: []int64{4, 0, 0, 2}, countErrs: []error{nil, nil, late}})
		raw, _ := json.Marshal(meta)
		if !strings.Contains(string(raw), `"left_not_counted":["new_not_checked"]`) || strings.Contains(string(raw), `"new_not_checked":{`) ||
			!strings.Contains(string(raw), `"confirmed_no_owner":{"count":4`) || !strings.Contains(string(raw), `"waiting_for_input":{"count":2`) {
			t.Errorf("%v: %s", late, raw)
		}
		meta = leftOf(t, &fakeFindingReader{countErrs: []error{late, late, late, late}})
		if meta["left"] != nil || meta["left_not_counted"] == nil {
			t.Errorf("%v: %v", late, meta)
		}
	}
}

// failingOnce refuses the first question for the organization's AI policy.
type failingOnce struct {
	fakeAIPolicy
	asked int
}

func (p *failingOnce) MCPPolicy(ctx context.Context, tenant shared.ID) (tenantdom.MCPSettings, error) {
	if p.asked++; p.asked == 1 {
		return tenantdom.MCPSettings{}, errors.New("down")
	}
	return p.fakeAIPolicy.MCPPolicy(ctx, tenant)
}

// A queue that fails is named and everything else of my_work stays: whether
// its count fails or its filter cannot be made. What was missing for the
// second reason is counted by the next call.
func TestMyWorkLeftIsAHint(t *testing.T) {
	tenant, user := shared.NewID().String(), shared.NewID().String()
	fr := &fakeFindingReader{counts: []int64{4, 9, 1, 2}, countErrs: []error{nil, errors.New("broken")}}
	h := newTestMCPWithPentest(fr, &fakePentestReader{})
	out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
	if err := h.workFindings(leftCaller(tenant, user), tenant, user, time.Now(), out); err != nil {
		t.Fatalf("one failing count failed my_work: %v", err)
	}
	left, _ := out.meta["left"].(map[string]workLeftDTO)
	if missing, _ := out.meta["left_not_counted"].([]string); !slices.Equal(missing, []string{"fix_reported_not_checked"}) ||
		len(left) != 3 || left["confirmed_no_owner"].Count != 4 || left["waiting_for_input"].Count != 2 || out.meta["findings_total"] == nil {
		t.Errorf("answered %v", out.meta)
	}

	h = newTestMCPWithPentest(&countingFindingReader{fakeFindingReader: &fakeFindingReader{}}, &fakePentestReader{})
	h.SetAIPolicy(&failingOnce{})
	for i, want := range [][]string{{"confirmed_no_owner"}, nil} {
		out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
		h.workLeft(leftCaller(tenant, user), tenant, out)
		left, _ := out.meta["left"].(map[string]workLeftDTO)
		if missing, _ := out.meta["left_not_counted"].([]string); !slices.Equal(missing, want) || len(left) != len(leftQueues())-len(want) {
			t.Errorf("call %d answered %v", i+1, out.meta)
		}
	}
}
