package audit_test

import (
	"context"
	"errors"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// batchRepo refuses the entry of one resource, together and alone.
type batchRepo struct {
	auditdom.Repository
	refuse  string
	chained bool
	stored  []*auditdom.AuditLog
	batches int
}

func (r *batchRepo) ChainsInDatabase() bool { return r.chained }

func (r *batchRepo) Create(ctx context.Context, l *auditdom.AuditLog) error {
	if l.ResourceID() == r.refuse {
		return errors.New("refused")
	}
	r.stored = append(r.stored, l)
	return ctx.Err()
}

func (r *batchRepo) CreateBatch(ctx context.Context, logs []*auditdom.AuditLog) error {
	r.batches++
	for _, l := range logs {
		if l.ResourceID() == r.refuse {
			return errors.New("refused")
		}
	}
	r.stored = append(r.stored, logs...)
	return ctx.Err()
}

type countedLookup struct{ asked int }

func (c *countedLookup) ActorEmail(context.Context, shared.ID) string {
	c.asked++
	return "owner@example.com"
}

// The events of one act are stored together, after the request ended too, and
// the actor is looked up once. An entry that is refused is reported alone and
// does not take the others with it.
func TestLogEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	event := func(id string) auditapp.AuditEvent {
		return auditapp.NewSuccessEvent(auditdom.ActionFindingReviewerSet, auditdom.ResourceTypeFinding, id)
	}
	actx := auditapp.AuditContext{TenantID: shared.NewID().String(), ActorID: shared.NewID().String()}
	for name, c := range map[string]struct {
		refuse  string
		batches int
		stored  []string
	}{
		"together":       {"", 1, []string{"a", "b", "c"}},
		"one is refused": {"b", 1, []string{"a", "c"}},
	} {
		repo, look := &batchRepo{refuse: c.refuse, chained: true}, &countedLookup{}
		svc := auditapp.NewAuditService(repo, logger.NewNop())
		svc.SetActorEmailLookup(look)
		errs := svc.LogEvents(ctx, actx, []auditapp.AuditEvent{event("a"), event("b"), event("c")})
		for i, id := range []string{"a", "b", "c"} {
			if (errs[i] != nil) != (id == c.refuse) {
				t.Errorf("%s: %s: %v", name, id, errs[i])
			}
		}
		if len(repo.stored) != len(c.stored) || repo.batches != c.batches || look.asked != 1 {
			t.Fatalf("%s: stored %d, %d batches, actor asked %d times", name, len(repo.stored), repo.batches, look.asked)
		}
		for i, l := range repo.stored {
			if l.ResourceID() != c.stored[i] || l.ActorEmail() != "owner@example.com" || l.TenantID() == nil || l.TenantID().String() != actx.TenantID {
				t.Errorf("%s: entry %d is of %s by %s", name, i, l.ResourceID(), l.ActorEmail())
			}
		}
	}
}
