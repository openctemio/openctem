package audit_test

import (
	"context"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The name of a finding can quote code: the record keeps the name, not the value.
func TestLogEvent_HidesQuotedValues(t *testing.T) {
	const said, shown = `Found setPassword("sunflower") here`, `Found setPassword("[REDACTED]") here`
	repo := &batchRepo{chained: true}
	ev := auditapp.NewSuccessEvent(auditdom.ActionFindingReviewerSet, auditdom.ResourceTypeFinding, "f-1").
		WithResourceName(said).WithMessage(said).WithMetadata("title", said)
	actx := auditapp.AuditContext{TenantID: shared.NewID().String()}
	if err := auditapp.NewAuditService(repo, logger.NewNop()).LogEvent(context.Background(), actx, ev); err != nil {
		t.Fatal(err)
	}
	if len(repo.stored) != 1 {
		t.Fatalf("stored %d entries", len(repo.stored))
	}
	l := repo.stored[0]
	if l.ResourceName() != shown || l.Message() != shown || l.Metadata()["title"] != shown {
		t.Errorf("got %q, %q and %v", l.ResourceName(), l.Message(), l.Metadata())
	}
}
