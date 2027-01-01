package retest

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/validation"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestBulkOutcome(t *testing.T) {
	for err, want := range map[error]string{
		nil:                   BulkQueued,
		retestdom.ErrInFlight: BulkInFlight,
		fmt.Errorf("%w: cooldown", retestdom.ErrRateLimited): BulkRateLimited,
		retestdom.ErrNoSensor:                                BulkNoSensor,
		retestdom.ErrNoTemplateSensor:                        BulkNoSensor,
		retestdom.ErrTooSoon:                                 BulkRateLimited,
		validation.ErrTargetRefused:                          BulkNotEligible,
		retestdom.ErrNotEligible:                             BulkNotEligible,
		shared.ErrNotFound:                                   BulkNotFound,
		errors.New("boom"):                                   BulkFailed,
	} {
		if got := bulkOutcome(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

// Each finding answers why nothing was queued, and one whose retest still
// runs answers with that retest, also inside the cooldown.
func TestRequestMany_SaysWhyAndNamesTheRunningRetest(t *testing.T) {
	now := time.Now()
	running := &retestdom.Retest{ID: shared.NewID(), Status: retestdom.StatusPending}
	settled := &retestdom.Retest{ID: shared.NewID(), Status: retestdom.StatusCompleted}
	for name, c := range map[string]struct {
		set             func(*pvFixture)
		outcome, reason string
		retest          *retestdom.Retest
	}{
		"queued":  {set: func(*pvFixture) {}, outcome: BulkQueued},
		"running": {set: func(fx *pvFixture) { fx.store.last, fx.store.earlier = &now, []*retestdom.Retest{running} }, outcome: BulkInFlight, retest: running},
		"too soon": {set: func(fx *pvFixture) { fx.store.last, fx.store.earlier = &now, []*retestdom.Retest{settled} },
			outcome: BulkRateLimited, reason: ReasonTooSoon},
		"too soon, list unread": {set: func(fx *pvFixture) { fx.store.last, fx.store.listErr = &now, errors.New("down") },
			outcome: BulkRateLimited, reason: ReasonTooSoon},
		"organization busy": {set: func(fx *pvFixture) { fx.store.pending = MaxPendingManual }, outcome: BulkRateLimited},
		"out of scope": {set: func(fx *pvFixture) { fx.disp.refuses = fmt.Errorf("%w: excluded", validation.ErrTargetRefused) },
			outcome: BulkNotEligible, reason: ReasonTargetRefused},
		"no sensor": {set: func(fx *pvFixture) { fx.sensors.retestTools = nil }, outcome: BulkNoSensor, reason: ReasonNoSensor},
		"no rule":   {set: func(fx *pvFixture) { fx.finding.SetRuleID("") }, outcome: BulkNotEligible, reason: ReasonNoToolRule},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newPVFixture(t, vulnerability.FindingSourceDAST, "nuclei", "exposed-panel")
			c.set(fx)
			res := fx.service().RequestMany(context.Background(), BulkInput{TenantID: fx.tenant, FindingIDs: []shared.ID{fx.finding.ID()}})
			it := res.Items[0]
			if it.Outcome != c.outcome || it.Reason != c.reason || res.Counts[c.outcome] != 1 {
				t.Fatalf("%+v, want %s %q", it, c.outcome, c.reason)
			}
			if (it.RetestID != nil) != (c.outcome == BulkQueued || c.retest != nil) || (c.retest != nil && *it.RetestID != c.retest.ID) {
				t.Errorf("retest %v", it.RetestID)
			}
			if c.outcome != BulkQueued && len(fx.disp.tool)+len(fx.disp.validated) != 0 {
				t.Error("a sensor job was queued")
			}
		})
	}
}
