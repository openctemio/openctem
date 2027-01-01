package retest_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
)

// One finding checked now by one person: the cooldown and the asset limit
// refuse it with the reason and when to try again, and nothing waits.
func TestRetestDB_ValidateNowLimits(t *testing.T) {
	fx := newFixture(t)
	r := fx.fixReports()
	ids := fx.plainFindings(4, 4)
	ctx := context.Background()
	for _, id := range ids[:3] {
		if _, err := r.proof.ValidateNow(ctx, fx.tenant, id); err != nil {
			t.Fatalf("check now: %v", err)
		}
	}
	_, err := r.proof.ValidateNow(ctx, fx.tenant, ids[0])
	if !errors.Is(err, retestdom.ErrRateLimited) || !strings.Contains(err.Error(), "try again after ") {
		t.Fatalf("again at once: %v", err)
	}
	_, err = r.proof.ValidateNow(ctx, fx.tenant, ids[3])
	if !errors.Is(err, retestdom.ErrRateLimited) || !strings.Contains(err.Error(), "asset") {
		t.Fatalf("fourth on one asset: %v", err)
	}
	if got := fx.checks(); got != 3 {
		t.Errorf("checks = %d, want 3", got)
	}
	if got := fx.waiting(); got != 0 {
		t.Errorf("waiting = %d, want 0", got)
	}
}
