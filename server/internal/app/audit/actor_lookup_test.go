package audit_test

import (
	"context"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type capturingRepo struct {
	auditdom.Repository
	last *auditdom.AuditLog
}

func (r *capturingRepo) Create(_ context.Context, l *auditdom.AuditLog) error { r.last = l; return nil }
func (r *capturingRepo) ChainsInDatabase() bool                               { return true }

type fixedLookup map[string]string

func (f fixedLookup) ActorEmail(_ context.Context, id shared.ID) string { return f[id.String()] }

// An audit write that holds only the actor's id still names the person: the
// service fills the address in. An address the caller gave is never replaced,
// and an unknown id keeps the id alone.
func TestLogEvent_NamesTheActorWhoseIDWasGiven(t *testing.T) {
	actor, other := shared.NewID(), shared.NewID()
	tenant := "01a21c21-5096-79db-a340-635ed08cdb20"
	repo := &capturingRepo{}
	svc := auditapp.NewAuditService(repo, logger.NewNop())
	svc.SetActorEmailLookup(fixedLookup{actor.String(): "owner@example.com"})
	ev := auditapp.NewSuccessEvent(auditdom.ActionCampaignMemberRoleChanged, auditdom.ResourceTypeCampaign, "c-1")

	if err := svc.LogEvent(context.Background(), auditapp.AuditContext{TenantID: tenant, ActorID: actor.String()}, ev); err != nil {
		t.Fatal(err)
	}
	if got := repo.last.ActorEmail(); got != "owner@example.com" {
		t.Fatalf("actor email = %q, want the owner's address", got)
	}
	if err := svc.LogEvent(context.Background(), auditapp.AuditContext{TenantID: tenant, ActorID: actor.String(), ActorEmail: "given@example.com"}, ev); err != nil {
		t.Fatal(err)
	}
	if got := repo.last.ActorEmail(); got != "given@example.com" {
		t.Fatalf("a given address was replaced: %q", got)
	}
	if err := svc.LogEvent(context.Background(), auditapp.AuditContext{TenantID: tenant, ActorID: other.String()}, ev); err != nil {
		t.Fatal(err)
	}
	if got := repo.last.ActorEmail(); got != "" || repo.last.ActorID() == nil {
		t.Fatalf("unknown actor: email %q id %v", got, repo.last.ActorID())
	}
	if got := svc.PersonLabel(context.Background(), actor.String()); got != "owner@example.com" {
		t.Fatalf("PersonLabel = %q", got)
	}
	if got := svc.PersonLabel(context.Background(), other.String()); got != other.String() {
		t.Fatalf("PersonLabel of an unknown id = %q", got)
	}
}
