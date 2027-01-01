package cirun

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type adviceRepo struct {
	cirun.Repository
	tenant shared.ID
	ids    []shared.ID
	err    error
}

func (r *adviceRepo) FindingFixAdvice(_ context.Context, tenant shared.ID, ids []shared.ID) (map[shared.ID]cirun.FixAdvice, error) {
	r.tenant, r.ids = tenant, ids
	out := map[shared.ID]cirun.FixAdvice{}
	for _, id := range ids {
		out[id] = cirun.FixAdvice{Recommendation: "add a USER line."}
	}
	return out, r.err
}

// The fix is read for the run's organization, and a failed read leaves the
// verdict as it was.
func TestServiceAddsFixAdvice(t *testing.T) {
	tenant, id := shared.NewID(), shared.NewID()
	verdict := func() cirun.GateVerdict {
		return cirun.GateVerdict{Reasons: []cirun.GateReason{{Code: cirun.ReasonSeverity, FindingID: id.String()}}}
	}
	repo := &adviceRepo{}
	s := &Service{repo: repo, log: logger.NewNop()}
	v := verdict()
	s.addFixAdvice(context.Background(), tenant, &v)
	if repo.tenant != tenant || len(repo.ids) != 1 || v.Reasons[0].Fix != "add a USER line." {
		t.Errorf("tenant %s, ids %v, reason %+v", repo.tenant, repo.ids, v.Reasons[0])
	}
	repo.err = errors.New("down")
	v = verdict()
	s.addFixAdvice(context.Background(), tenant, &v)
	if v.Reasons[0].Fix != "" {
		t.Errorf("a failed read set a fix: %+v", v.Reasons[0])
	}
}
