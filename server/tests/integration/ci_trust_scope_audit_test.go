package integration

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// scopeAuditFake records the scope service's system audit events.
type scopeAuditFake struct {
	mu     sync.Mutex
	events []scopeAuditEvent
}

type scopeAuditEvent struct {
	tenantID string
	event    auditapp.AuditEvent
}

func (f *scopeAuditFake) LogEvent(_ context.Context, actx auditapp.AuditContext, e auditapp.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, scopeAuditEvent{tenantID: actx.TenantID, event: e})
	return nil
}

// actions lists the actions recorded for resource id in tenantID, in order.
func (f *scopeAuditFake) actions(tenantID, id string) []auditdom.Action {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []auditdom.Action
	for _, e := range f.events {
		if e.tenantID == tenantID && e.event.ResourceID == id && e.event.ResourceType == auditdom.ResourceTypeScopeTarget {
			out = append(out, e.event.Action)
		}
	}
	return out
}

// Every scope entry a CI trust adds, puts into effect with a verified run
// or retires is in the audit log as a scope entry change of the owning
// organization (no person's request audits it otherwise), and nothing is
// recorded for another organization.
func TestCITrustScope_ChangesAreAudited(t *testing.T) {
	r := newCIScopeRig(t)
	ctx := context.Background()
	audit := &scopeAuditFake{}
	r.scope.SetAuditor(audit)
	r.settings.set(r.tenant, tenant.ScopeSettings{CIScopeRequiresProof: true})

	cfg := r.scopeTrust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	pattern := r.host + "/acme/*"
	e := r.entry(r.tenant, pattern)
	if e == nil {
		t.Fatal("the trust added no entry")
	}
	id := e.ID().String()
	if got := audit.actions(r.tenant.String(), id); len(got) != 1 || got[0] != auditdom.ActionScopeTargetCreated {
		t.Fatalf("after the trust was saved: %v, want [created]", got)
	}

	if code, _ := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "acme/api", "main", strings.Repeat("e", 40), nil)); code != http.StatusCreated {
		t.Fatalf("exchange: %d", code)
	}
	if got := audit.actions(r.tenant.String(), id); len(got) != 2 || got[1] != auditdom.ActionScopeTargetActivated {
		t.Fatalf("after the verified run: %v, want [created activated]", got)
	}

	if err := r.svc.DeleteTrustConfig(ctx, r.tenant, cfg.ID, cirunapp.Actor{}); err != nil {
		t.Fatal(err)
	}
	if got := audit.actions(r.tenant.String(), id); len(got) != 3 || got[2] != auditdom.ActionScopeTargetDeleted {
		t.Fatalf("after the trust was deleted: %v, want [created activated deleted]", got)
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	for _, ev := range audit.events {
		if ev.tenantID != r.tenant.String() {
			t.Fatalf("an event was recorded for another organization: %+v", ev)
		}
	}
}
