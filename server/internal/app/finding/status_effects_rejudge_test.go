package finding

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memRejudge struct {
	tenant shared.ID
	actor  string
	ids    []shared.ID
	calls  int
}

func (m *memRejudge) FindingsDecided(_ context.Context, tenantID shared.ID, actorID string, ids []shared.ID) {
	m.calls++
	m.tenant, m.actor, m.ids = tenantID, actorID, append(m.ids, ids...)
}

// An applied move to a status the CI gate honors (false positive,
// duplicate, accepted) asks the CI gate to re-judge the merge requests the
// finding blocked, once per batch, in the mover's tenant; any other move,
// and a "move" that changed nothing, asks nothing.
func TestAfterStatusChange_QueuesCIRejudgeForGateDecisions(t *testing.T) {
	tenant := shared.NewID()
	mk := func() *vulnerability.Finding {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "x")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	fp, dup, acc, fixed, same := mk(), mk(), mk(), mk(), mk()
	q := &memRejudge{}
	s := &VulnerabilityService{logger: logger.NewNop()}
	s.SetCIRejudgeQueue(q)
	s.afterStatusChange(context.Background(), tenant, "user-1", []statusChange{
		{f: fp, old: vulnerability.FindingStatusNew, new: vulnerability.FindingStatusFalsePositive},
		{f: dup, old: vulnerability.FindingStatusConfirmed, new: vulnerability.FindingStatusDuplicate},
		{f: acc, old: vulnerability.FindingStatusConfirmed, new: vulnerability.FindingStatusAccepted},
		{f: fixed, old: vulnerability.FindingStatusConfirmed, new: vulnerability.FindingStatusInProgress},
		{f: same, old: vulnerability.FindingStatusFalsePositive, new: vulnerability.FindingStatusFalsePositive},
	})
	if q.calls != 1 || q.tenant != tenant || q.actor != "user-1" || len(q.ids) != 3 ||
		q.ids[0] != fp.ID() || q.ids[1] != dup.ID() || q.ids[2] != acc.ID() {
		t.Fatalf("re-judge asked %d times for %v (tenant %s actor %q)", q.calls, q.ids, q.tenant, q.actor)
	}

	none := &memRejudge{}
	s.SetCIRejudgeQueue(none)
	s.afterStatusChange(context.Background(), tenant, "user-1", []statusChange{
		{f: fixed, old: vulnerability.FindingStatusNew, new: vulnerability.FindingStatusConfirmed},
	})
	if none.calls != 0 {
		t.Fatal("a move the gate does not honor asked for a re-judge")
	}
}
