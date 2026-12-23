package ingest

import (
	"context"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// labelAuditRepo reports the label each entry is written with.
type labelAuditRepo struct {
	*chainAuditRepo
	labels chan string
}

func (r labelAuditRepo) Create(ctx context.Context, log *audit.AuditLog) error {
	l, _ := vialabel.From(ctx)
	r.labels <- l.Name
	return r.chainAuditRepo.Create(ctx, log)
}

// The audit entry of an import is written after the request is over and still
// names the API key that sent it.
func TestIngestAuditLogKeepsTheLabel(t *testing.T) {
	svc, _, _ := newIngestAuditFixture(t)
	repo := labelAuditRepo{newChainAuditRepo(), make(chan string, 1)}
	svc.auditSvc = auditapp.NewAuditService(repo, logger.NewNop())
	tenant := shared.NewID()
	ctx, cancel := context.WithCancel(vialabel.With(context.Background(), vialabel.APIKey(tenant, nil, shared.NewID().String(), "nightly import")))
	svc.createIngestAuditLog(ctx, &sensor.Sensor{ID: shared.NewID(), Name: "scanner-01"}, tenant, ingestReport(), &Output{ReportID: "r"})
	cancel()
	select {
	case got := <-repo.labels:
		if got != "nightly import" {
			t.Errorf("the entry is labeled %q, want the key's name", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no audit entry")
	}
}
