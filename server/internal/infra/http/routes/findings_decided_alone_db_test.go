package routes

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// decided_alone=true ("Decided by one person") lists the findings whose
// current false positive or accepted risk one person decided: the latest
// approved request for the status the finding holds was single_person or
// self_approved. A two-person decision, an older one-person decision
// replaced by a two-person one, a reopened finding and a pending request do
// not count; the data scope and the tenant still apply.
func TestFindingsList_DecidedAlone(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	finding := func(tenant, asset, status string) shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, 'sast', 'da-tool', 'da finding', 'critical', $1::text, $4)`, id.String(), tenant, asset, status)
		return id
	}
	decision := func(tenant string, f shared.ID, status string, alone, self bool, at string) {
		h.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, justification, status,
				single_person, self_approved, approved_at)
			VALUES ($1, $2, $3, $4, 'da', 'approved', $5, $6, NOW() - $7::interval)`,
			shared.NewID().String(), tenant, f.String(), status, alone, self, at)
	}

	aloneFP := finding(tid, h.assetA.String(), "false_positive")
	decision(tid, aloneFP, "false_positive", true, false, "1 hour")
	aloneAccepted := finding(tid, h.assetA.String(), "accepted")
	decision(tid, aloneAccepted, "accepted", true, false, "1 hour")
	soleMember := finding(tid, h.assetA.String(), "false_positive")
	decision(tid, soleMember, "false_positive", false, true, "1 hour")
	twoPeople := finding(tid, h.assetA.String(), "false_positive")
	decision(tid, twoPeople, "false_positive", false, false, "1 hour")
	replaced := finding(tid, h.assetA.String(), "false_positive")
	decision(tid, replaced, "false_positive", true, false, "2 days")
	decision(tid, replaced, "false_positive", false, false, "1 hour")
	reopened := finding(tid, h.assetA.String(), "confirmed")
	decision(tid, reopened, "false_positive", true, false, "1 hour")
	pending := finding(tid, h.assetA.String(), "confirmed")
	h.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, justification, status, single_person)
		VALUES ($1, $2, $3, 'false_positive', 'da', 'pending', false)`, shared.NewID().String(), tid, pending.String())
	outOfScope := finding(tid, h.assetB.String(), "false_positive")
	decision(tid, outOfScope, "false_positive", true, false, "1 hour")

	other, otherAsset := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "da-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'da-other.example', 'domain')`, otherAsset.String(), other.String())
	otherAlone := finding(other.String(), otherAsset.String(), "false_positive")
	decision(other.String(), otherAlone, "false_positive", true, false, "1 hour")

	want := func(c flCaller, expect ...shared.ID) {
		t.Helper()
		ids, _, _ := h.listIDs(t, c, "decided_alone=true&state=all&tool_name=da-tool")
		got := slices.Clone(ids)
		slices.Sort(got)
		exp := make([]string, 0, len(expect))
		for _, id := range expect {
			exp = append(exp, id.String())
		}
		slices.Sort(exp)
		if !slices.Equal(got, exp) {
			t.Errorf("%s: decided_alone=true = %v, want %v", c.name, got, exp)
		}
	}
	want(flCaller{"owner", h.owner, true}, aloneFP, aloneAccepted, soleMember, outOfScope)
	want(flCaller{"memberA", h.memberA, false}, aloneFP, aloneAccepted, soleMember)

	// false: everything else the caller sees.
	_, all, _ := h.listIDs(t, flCaller{"owner", h.owner, true}, "state=all&tool_name=da-tool")
	_, notAlone, _ := h.listIDs(t, flCaller{"owner", h.owner, true}, "decided_alone=false&state=all&tool_name=da-tool")
	if notAlone != all-4 {
		t.Errorf("decided_alone=false = %d, want %d", notAlone, all-4)
	}
}
