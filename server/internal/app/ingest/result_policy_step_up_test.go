package ingest

import (
	"context"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type savingPolicyStore struct {
	policyStore
	saved int
}

func (s *savingPolicyStore) SavePolicy(_ context.Context, p *sensorresult.Policy, _ *audit.AuditLog) error {
	s.saved++
	s.policy = *p
	return nil
}

// Without a re-authentication gate a loosening is refused, never saved
// unchecked; holding results back still works.
func TestUpdateResultPolicy_NoGateRefusesLoosening(t *testing.T) {
	tenant, by := shared.NewID(), shared.NewID()
	store := &savingPolicyStore{policyStore: policyStore{policy: sensorresult.DefaultPolicy(tenant)}}
	s := &Service{logger: logger.NewNop()}
	s.SetResultQuarantine(store, sensorresult.DefaultLimits())
	actx := auditapp.AuditContext{ActorID: by.String()}

	if _, err := s.UpdateResultPolicy(context.Background(), actx, tenant, sensorresult.ModeWarn, false, by); err == nil || store.saved != 0 {
		t.Fatalf("apply results without a gate: err %v, saved %d times", err, store.saved)
	}
	if _, err := s.UpdateResultPolicy(context.Background(), actx, tenant, sensorresult.ModeQuarantine, true, by); err == nil || store.saved != 0 {
		t.Fatalf("accept advisory evidence without a gate: err %v, saved %d times", err, store.saved)
	}
	if _, err := s.UpdateResultPolicy(context.Background(), actx, tenant, sensorresult.ModeQuarantine, false, by); err != nil || store.saved != 1 {
		t.Fatalf("hold results: err %v, saved %d times", err, store.saved)
	}
}
