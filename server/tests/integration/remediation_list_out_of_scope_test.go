package integration

// The remediation list leaves findings of out-of-scope assets out of the
// order, the reason, the overdue filter and the place; and a reader never
// learns of a pentest finding hidden from them through the order.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func (r *rtRig) outOfScope(id shared.ID) {
	r.t.Helper()
	r.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, id.String())
}

func TestRemediationList_OutOfScopeAssetDoesNotRank(t *testing.T) {
	r := newRTRig(t)
	future := time.Now().UTC().Add(30 * 24 * time.Hour)

	retired := r.classed(r.assetA, "P0", "critical", &future)
	r.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, retired.String())
	mixed := r.task("mixed", r.classed(r.assetA, "P2", "high", &future), retired)
	plain := r.task("plain", r.classed(r.assetA, "P1", "high", &future))
	r.recompute(mixed, plain)
	r.outOfScope(retired) // the flag moves without a recompute

	for name, got := range map[string]rlPage{"admin": r.asAdmin("view=decide"), "member": r.asMember("view=decide")} {
		assert.Equal(t, []shared.ID{plain, mixed}, got.ids(), name)
		assert.Equal(t, []string{"priority", ""}, got.why(), name)
	}
}

func TestRemediationList_OutOfScopeCriticalAssetIsNoReason(t *testing.T) {
	r := newRTRig(t)
	future := time.Now().UTC().Add(30 * 24 * time.Hour)
	crown := shared.NewID()
	r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality) VALUES ($1, $2, $3, 'domain', 'critical')`,
		crown.String(), r.tenant.String(), "rl-"+crown.String()+".example.com")

	retired := r.classed(crown, "P1", "high", &future)
	first := r.task("first", r.classed(r.assetA, "P1", "high", &future), retired)
	second := r.task("second", r.classed(r.assetA, "P2", "high", &future))
	r.recompute(first, second)
	r.outOfScope(retired)

	got := r.asAdmin("view=decide")
	require.Equal(t, []shared.ID{first, second}, got.ids())
	assert.Equal(t, []string{"priority", ""}, got.why())
}

func TestRemediationList_OutOfScopeAssetIsNotOverdueOrPlaced(t *testing.T) {
	r := newRTRig(t)
	now := time.Now().UTC()
	future, past := now.Add(30*24*time.Hour), now.Add(-100*time.Hour)

	retired := r.at(r.classed(r.assetA, "P2", "high", &past), "retired/old.go", 1)
	live := r.at(r.classed(r.assetA, "P2", "high", &future), "live/app.go", 2)
	task := r.task("one", live, retired)
	r.recompute(task)
	r.outOfScope(retired)

	for name, over := range map[string]rlPage{"admin": r.asAdmin("view=decide&overdue=true"), "member": r.asMember("view=decide&overdue=true")} {
		assert.Empty(t, over.ids(), name)
		assert.Zero(t, over.Total, name)
	}

	got, body := r.rows(r.adminCtx(), r.admin, readBoth...)
	require.NotNil(t, got[task])
	assert.Equal(t, "live/app.go", got[task].File)
	assert.Equal(t, 1, got[task].Files)
	assert.NotContains(t, body, "retired/old.go")
}

func TestRemediationList_HiddenPentestFindingDoesNotRankWhenNothingElseIsOpen(t *testing.T) {
	r := newRTRig(t)
	future := time.Now().UTC().Add(30 * 24 * time.Hour)

	done := r.classed(r.assetA, "P2", "high", &future)
	mixed := r.task("mixed", done)
	plain := r.task("plain", r.classed(r.assetA, "P1", "high", &future))

	campaign, pen := shared.NewID(), shared.NewID()
	r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, tlp) VALUES ($1, $2, 'rt campaign', 'amber')`, campaign.String(), r.tenant.String())
	r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status, pentest_campaign_id, priority_class, is_in_kev)
		VALUES ($1::uuid, $2, $3, 'pentest', 'manual', 'm', 't', 'critical', $1::text, 'confirmed', $4, 'P0', true)`,
		pen.String(), r.tenant.String(), r.assetA.String(), campaign.String())
	r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`,
		r.tenant.String(), mixed.String(), pen.String())
	r.setStatus(done, "resolved", "")
	r.recompute(mixed, plain)

	// Sees every asset, but is neither an administrator nor in the campaign.
	ctx := shared.WithFindingViewer(context.Background(), shared.FindingViewer{UserID: r.member})
	res, err := r.repo.ListTasks(ctx, r.tenant, remediation.TaskFilter{Sort: remediation.TaskSortUrgency, WhyUrgent: true}, pagination.New(1, 50))
	require.NoError(t, err)
	require.Len(t, res.Data, 2)
	assert.Equal(t, plain, res.Data[0].ID)
	assert.Equal(t, mixed, res.Data[1].ID)
	assert.Nil(t, res.Data[1].WhyUrgent)
}
