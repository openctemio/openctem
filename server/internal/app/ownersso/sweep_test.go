package ownersso

import (
	"context"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type staleDrafts struct {
	ssodraft.Repository
	before time.Time
	gone   []*ssodraft.Draft
}

func (s *staleDrafts) DeleteStaleForPlatform(_ context.Context, before time.Time, _ int) ([]*ssodraft.Draft, error) {
	s.before = before
	return s.gone, nil
}

type auditTrail struct {
	contexts []auditapp.AuditContext
	events   []auditapp.AuditEvent
}

func (a *auditTrail) LogEvent(_ context.Context, c auditapp.AuditContext, e auditapp.AuditEvent) error {
	a.contexts, a.events = append(a.contexts, c), append(a.events, e)
	return nil
}

// A setup untouched for 30 days is removed, and its organization's audit log
// says the system did it.
func TestSweepStaleDrafts(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	d := &ssodraft.Draft{ID: shared.NewID(), TenantID: shared.NewID(), Provider: "entra_id", Revision: 3, SecretEncrypted: "sealed"}
	repo := &staleDrafts{gone: []*ssodraft.Draft{d}}
	trail := &auditTrail{}
	s := NewService(Deps{Drafts: repo, OrganizationLog: trail}, logger.NewNop())

	n, err := s.SweepStaleDrafts(context.Background(), now)
	if err != nil || n != 1 {
		t.Fatalf("swept %d, %v", n, err)
	}
	if want := now.Add(-30 * 24 * time.Hour); !repo.before.Equal(want) {
		t.Errorf("cut off at %v, want %v", repo.before, want)
	}
	if len(trail.events) != 1 || trail.events[0].Action != auditdom.ActionSSODraftDiscarded ||
		trail.events[0].ResourceID != d.ID.String() {
		t.Fatalf("audit %+v", trail.events)
	}
	if c := trail.contexts[0]; c.TenantID != d.TenantID.String() || c.ActorID != "" || c.ActorEmail != "system:stale-sign-in-setup" {
		t.Errorf("actor %+v", c)
	}
}
