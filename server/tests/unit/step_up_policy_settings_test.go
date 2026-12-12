package unit

import (
	"context"
	"errors"
	"testing"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The organization's re-verification policy (docs/architecture/step-up-reauth.md):
// an organization without a saved policy and a new one are asked for the
// critical core only (owner decision 2026-12-12), a saved policy is kept as
// saved, the critical floor cannot be lowered, and every change is audited.

func TestStepUpPolicy_ExistingAndNewOrganizations(t *testing.T) {
	_, repo := newTestTenantServiceWithOptions()
	existing := seedTenant(repo, "Old", "old-org")
	off := stepup.Rule{Mode: stepup.ModeOff}
	core := stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window10m}
	if got := existing.TypedSettings().Security.EffectiveStepUp(); got != (stepup.Policy{Critical: core, Sensitive: off, Routine: off}) {
		t.Fatalf("an organization without a stored policy: the critical core once per 10 minutes, sensitive off: %+v", got)
	}
	fresh, err := tenant.NewTenant("New", "new-org", shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	if got := fresh.TypedSettings().Security.EffectiveStepUp(); got != (stepup.Policy{Critical: core, Sensitive: off, Routine: off}) {
		t.Fatalf("a new organization: the critical core once per 10 minutes, sensitive off: %+v", got)
	}
}

func TestStepUpPolicy_FloorCannotBeLowered(t *testing.T) {
	ctx := context.Background()
	svc, repo := newTestTenantServiceWithOptions()
	tn := seedTenant(repo, "Team", "team-floor")
	actx := auditsvc.AuditContext{ActorID: shared.NewID().String()}
	for _, critical := range []stepup.Rule{
		{Mode: stepup.ModeOff},
		{Mode: stepup.ModeWindow, Window: stepup.Window1h},
		{Mode: stepup.ModeWindow, Window: stepup.WindowSession},
	} {
		p := stepup.DefaultPolicy()
		p.Critical = critical
		_, err := svc.UpdateSecuritySettings(ctx, tn.ID().String(), tenantapp.UpdateSecuritySettingsInput{StepUp: &p}, actx)
		if !errors.Is(err, stepup.ErrBelowFloor) {
			t.Fatalf("critical %+v: got %v, want ErrBelowFloor", critical, err)
		}
	}
	if got := repo.tenants[tn.ID().String()].TypedSettings().Security.EffectiveStepUp(); got != stepup.LegacyPolicy() {
		t.Fatalf("a refused change must store nothing: %+v", got)
	}
}

func TestStepUpPolicy_ChangeIsSavedAndAudited(t *testing.T) {
	ctx := context.Background()
	auditRepo := newMockAuditRepo()
	svc, repo := newTestTenantServiceWithOptions(tenantapp.WithTenantAuditService(auditsvc.NewAuditService(auditRepo, logger.NewNop())))
	tn := seedTenant(repo, "Team", "team-audit")
	other := seedTenant(repo, "Other", "team-other")
	actx := auditsvc.AuditContext{ActorID: shared.NewID().String()}

	stepUpChanges := func() []*audit.AuditLog {
		var out []*audit.AuditLog
		for _, l := range auditRepo.logs {
			if l.Action() == audit.ActionTenantStepUpPolicyChanged {
				out = append(out, l)
			}
		}
		return out
	}

	// Turning the sensitive tier on (from no saved policy) is saved as
	// given and audited as a tightening.
	strict := stepup.Policy{
		Critical:  stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window10m},
		Sensitive: stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window1h},
		Routine:   stepup.Rule{Mode: stepup.ModeOff},
	}
	if _, err := svc.UpdateSecuritySettings(ctx, tn.ID().String(), tenantapp.UpdateSecuritySettingsInput{StepUp: &strict}, actx); err != nil {
		t.Fatal(err)
	}
	if got := repo.tenants[tn.ID().String()].TypedSettings().Security.EffectiveStepUp(); got != strict {
		t.Fatalf("saved %+v", got)
	}
	if c := stepUpChanges(); len(c) != 1 || c[0].Severity() == audit.SeverityHigh {
		t.Fatalf("want one entry, not high, for a stricter policy, got %d", len(c))
	}

	// Turning it off again is a loosening: audited high.
	loose := stepup.Policy{
		Critical:  stepup.Rule{Mode: stepup.ModeEveryTime},
		Sensitive: stepup.Rule{Mode: stepup.ModeOff},
		Routine:   stepup.Rule{Mode: stepup.ModeOff},
	}
	if _, err := svc.UpdateSecuritySettings(ctx, tn.ID().String(), tenantapp.UpdateSecuritySettingsInput{StepUp: &loose}, actx); err != nil {
		t.Fatal(err)
	}
	if got := repo.tenants[tn.ID().String()].TypedSettings().Security.EffectiveStepUp(); got != loose {
		t.Fatalf("saved %+v", got)
	}
	// Tenant isolation: another organization's policy is untouched.
	if got := repo.tenants[other.ID().String()].TypedSettings().Security.EffectiveStepUp(); got != stepup.LegacyPolicy() {
		t.Fatalf("another organization changed: %+v", got)
	}
	changed := stepUpChanges() // the mock keeps no order
	var high []*audit.AuditLog
	for _, l := range changed {
		if l.Severity() == audit.SeverityHigh {
			high = append(high, l)
		}
	}
	if len(changed) != 2 || len(high) != 1 {
		t.Fatalf("want one more entry, high, for a looser policy: %d entries, %d high", len(changed), len(high))
	}
	if high[0].Metadata()["before"] == nil || high[0].Metadata()["after"] == nil {
		t.Fatalf("the entry names the rules before and after: %+v", high[0].Metadata())
	}

	// Saving the same policy again records nothing new.
	if _, err := svc.UpdateSecuritySettings(ctx, tn.ID().String(), tenantapp.UpdateSecuritySettingsInput{StepUp: &loose}, actx); err != nil {
		t.Fatal(err)
	}
	if n := len(stepUpChanges()); n != 2 {
		t.Fatalf("an unchanged policy must not be audited again, got %d entries", n)
	}
}
