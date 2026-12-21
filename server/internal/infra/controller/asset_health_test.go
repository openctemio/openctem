package controller

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeHealthStore struct {
	tenants []string
	left    map[string]int // assets left per tenant
	fail    string
	calls   []string
}

func (f *fakeHealthStore) DueTenants(context.Context, time.Duration, int) ([]string, error) {
	return f.tenants, nil
}

func (f *fakeHealthStore) RefreshBatch(_ context.Context, t string, limit int) (int, error) {
	f.calls = append(f.calls, t)
	if t == f.fail {
		return 0, errors.New("boom")
	}
	n := min(f.left[t], limit)
	f.left[t] -= n
	return n, nil
}

// Each due tenant is refreshed to its end; one tenant's failure does not stop
// the others.
func TestAssetHealthController_RefreshesEveryDueTenant(t *testing.T) {
	s := &fakeHealthStore{tenants: []string{"a", "bad", "b"}, fail: "bad",
		left: map[string]int{"a": 2*assetHealthBatchSize + 5, "b": 3}}
	c := NewAssetHealthController(s, 0, nil)
	n, err := c.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 2*assetHealthBatchSize+5+3 {
		t.Errorf("refreshed %d", n)
	}
	if s.left["a"] != 0 || s.left["b"] != 0 {
		t.Errorf("left %v", s.left)
	}
	// a: three batches (the last one short), bad: one failed try, b: one.
	if len(s.calls) != 5 {
		t.Errorf("calls %v", s.calls)
	}
}

// The tick stops at its budget; the store's cursor resumes the rest.
func TestAssetHealthController_StopsAtBudget(t *testing.T) {
	s := &fakeHealthStore{tenants: []string{"a"}, left: map[string]int{"a": 10 * assetHealthBatchSize}}
	c := NewAssetHealthController(s, time.Minute, nil)
	c.budget = -time.Second
	if n, _ := c.Reconcile(context.Background()); n != 0 || len(s.calls) != 0 {
		t.Errorf("ran past the budget: %d %v", n, s.calls)
	}
}
