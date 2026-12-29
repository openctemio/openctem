package integration

// One generator's run touches only its own suggestions, and every suggestion
// that is listed can be accepted
// (docs/rfcs/RFC-098-remediation-tasks.md §5 and §6).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// otherAlgorithm stores an open suggestion as another generator would.
func (r *rsRig) otherAlgorithm(tenant shared.ID, identity, state string, findings int) shared.ID {
	r.t.Helper()
	var id shared.ID
	require.NoError(r.t, r.db.QueryRowContext(context.Background(), `
		INSERT INTO remediation_suggestions (tenant_id, kind, algorithm, algorithm_version, action_key, key_kind, title, identity,
			member_count, confidence, state, snoozed_until)
		VALUES ($1, 'new_group', 'other_generator', 1, 'sol:other:' || $2, 'sol', 'Same cause', $2, $3, 0.9, $4::varchar,
			CASE WHEN $4::varchar = 'snoozed' THEN now() + interval '7 days' END)
		RETURNING id`, tenant.String(), identity, findings, state).Scan(&id))
	return id
}

func (r *rsRig) suggestionState(id shared.ID) (state, algorithm string) {
	r.t.Helper()
	require.NoError(r.t, r.db.QueryRowContext(context.Background(), `SELECT state, algorithm FROM remediation_suggestions WHERE id = $1`, id.String()).
		Scan(&state, &algorithm))
	return state, algorithm
}

func TestRemediationSuggestions_RunEndsOnlyItsOwn(t *testing.T) {
	r := newRSRig(t)
	a1 := r.keyed(r.assetA, djangoKey, "P1")
	a2 := r.keyed(r.assetA, djangoKey, "P1")
	proposed := r.otherAlgorithm(r.tenant, "other-proposed", "proposed", 2)
	snoozed := r.otherAlgorithm(r.tenant, "other-snoozed", "snoozed", 2)

	st := r.run()
	assert.Equal(t, 1, st.Created)
	assert.Zero(t, st.Expired, "the run made none of the other generator's suggestions, so it ends none")
	own := r.list(r.adminCtx(), remediation.SuggestionProposed)
	var ownID shared.ID
	for _, s := range own {
		if s.Algorithm == remediation.AlgorithmDeterministic {
			ownID = s.ID
		}
	}
	require.False(t, ownID.IsZero())

	// Its own suggestion still ends when its findings close.
	r.exec(`UPDATE findings SET status = 'resolved' WHERE id IN ($1, $2)`, a1.String(), a2.String())
	st = r.run()
	assert.Equal(t, 1, st.Expired)
	state, _ := r.suggestionState(ownID)
	assert.Equal(t, "expired", state)
	state, _ = r.suggestionState(proposed)
	assert.Equal(t, "proposed", state)
	state, _ = r.suggestionState(snoozed)
	assert.Equal(t, "snoozed", state)
}

// Two generators may propose the same thing. Only one open suggestion per
// identity is stored; the run keeps the one that is there, does not take it
// over, and stores everything else.
func TestRemediationSuggestions_RunMeetsTheSameProposal(t *testing.T) {
	r := newRSRig(t)
	r.keyed(r.assetA, djangoKey, "P1")
	r.keyed(r.assetA, djangoKey, "P1")
	r.run()
	mine := r.list(r.adminCtx())[0]
	r.exec(`UPDATE remediation_suggestions SET algorithm = 'other_generator' WHERE id = $1`, mine.ID.String())
	r.keyed(r.assetA, "upgrade:npm:lodash:4.17.21", "P1")
	r.keyed(r.assetA, "upgrade:npm:lodash:4.17.21", "P1")

	st := r.run()
	assert.Equal(t, 1, st.Created, "the new group is stored")
	assert.Equal(t, 1, st.Held, "the proposal that is already open is not stored twice")
	state, algorithm := r.suggestionState(mine.ID)
	assert.Equal(t, "proposed", state)
	assert.Equal(t, "other_generator", algorithm)
}

// A benchmark control that fails on several assets is one fix, so its
// suggestion becomes a task like any other.
func TestRemediationAccept_BenchmarkControlGroup(t *testing.T) {
	r := newAcceptRig(t)
	ctx := r.adminCtx()
	const key = "control:cis-linux:1.1.1"
	a := r.keyed(r.assetA, key, "P1")
	b := r.keyed(r.assetB, key, "P2")
	r.run()
	ss := r.list(ctx)
	require.Len(t, ss, 1)
	sg := ss[0]
	require.Equal(t, remediation.KindControl, sg.KeyKind)

	// Refusals first: findings the member cannot see, another tenant.
	_, err := r.sug.Accept(r.memberCtx(), remediationapp.AcceptInput{TenantID: r.tenant, ID: sg.ID, Version: sg.Version,
		ActorID: &r.member}, auditapp.AuditContext{})
	require.ErrorIs(t, err, remediation.ErrSuggestionHiddenMembers)
	_, err = r.sug.Accept(ctx, remediationapp.AcceptInput{TenantID: r.other, ID: sg.ID, Version: sg.Version,
		ActorID: &r.admin}, auditapp.AuditContext{})
	require.ErrorIs(t, err, shared.ErrNotFound)

	res, err := r.sug.Accept(ctx, remediationapp.AcceptInput{TenantID: r.tenant, ID: sg.ID, Version: sg.Version,
		ActorID: &r.admin}, auditapp.AuditContext{})
	require.NoError(t, err)
	require.Len(t, res.TaskIDs, 2, "one task per owner")
	members := map[shared.ID]string{}
	for _, id := range res.TaskIDs {
		for f, src := range r.taskMembers(id) {
			members[f] = src
		}
	}
	assert.Equal(t, map[shared.ID]string{a: "suggestion", b: "suggestion"}, members)

	action, err := r.sug.GetAction(ctx, r.tenant, res.ActionID)
	require.NoError(t, err)
	assert.Equal(t, remediation.KindControl, action.Kind)
	assert.Equal(t, "1.1.1", action.FixSpec["control"])
	tasks, err := r.svc.ListTasks(ctx, remediationapp.ListTasksInput{TenantID: r.tenant,
		Filter: remediation.TaskFilter{ActionKind: remediation.KindControl}}, pagination.New(1, 50))
	require.NoError(t, err)
	assert.Len(t, tasks.Data, 2, "the task list filters by this kind")
}
