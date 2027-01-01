package integration

// A task's owner is told when a suggestion gives them a task, and when fixed
// findings of their closed task come back (study 965 S5, S8). One notice per
// person for a bulk accept, none to the person who clicked, and none to
// somebody who can read no finding of the task.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type taskNotices struct {
	got []notificationdom.NotificationParams
}

func (c *taskNotices) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	c.got = append(c.got, p)
	return nil
}

// forUser is what one person was told, directly or as a member of a team.
func (c *taskNotices) forUser(user, group shared.ID) []notificationdom.NotificationParams {
	var out []notificationdom.NotificationParams
	for _, p := range c.got {
		if p.AudienceID == nil {
			continue
		}
		if *p.AudienceID == user || (p.Audience == notificationdom.AudienceGroup && *p.AudienceID == group) {
			out = append(out, p)
		}
	}
	return out
}

// newNoticeRig is the accept rig with a second administrator who does the
// accepting, the team holding the restricted member, and a notice recorder.
func newNoticeRig(t *testing.T) (*rsRig, shared.ID, *taskNotices) {
	t.Helper()
	r := newAcceptRig(t)
	clicker := shared.NewID()
	r.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'rt')`, clicker.String(), clicker.String()+"@rt.test")
	r.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, clicker.String(), r.tenant.String())
	t.Cleanup(func() {
		_, _ = r.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, clicker.String())
	})
	n := &taskNotices{}
	r.svc.SetNotifier(n)
	return r, clicker, n
}

// acceptFor accepts every open suggestion, giving each partition to owner.
func (r *rsRig) acceptFor(actor, owner shared.ID, want int) []shared.ID {
	r.t.Helper()
	r.run()
	ss := r.list(r.adminCtx())
	require.Len(r.t, ss, want)
	ids := make([]shared.ID, 0, len(ss))
	for _, sg := range ss {
		ids = append(ids, sg.ID)
	}
	// The suggestions route findings of one asset to one owner; name the
	// wanted owner on each before the bulk accept.
	for _, sg := range ss {
		r.exec(`UPDATE remediation_suggestions SET partitions = (
			SELECT jsonb_agg(p || jsonb_build_object('owner_user_id', $3::text, 'owner_group_id', ''))
			FROM jsonb_array_elements(partitions) p)
			WHERE tenant_id = $1 AND id = $2`, r.tenant.String(), sg.ID.String(), owner.String())
	}
	return ids
}

func TestTaskOwnerNotice_BulkAcceptIsOneNoticePerPerson(t *testing.T) {
	r, clicker, n := newNoticeRig(t)
	const keys = 20
	for i := range keys {
		r.keyed(r.assetA, fmt.Sprintf("upgrade:pypi:pkg%02d:1.0.0", i), "P0")
	}
	ids := r.acceptFor(clicker, r.member, keys)
	items, err := r.sug.AcceptMany(r.adminCtx(), r.tenant, ids, &clicker, auditapp.AuditContext{})
	require.NoError(t, err)
	for _, it := range items {
		require.Empty(t, it.Error)
	}

	got := n.forUser(r.member, r.group)
	require.Len(t, got, 1, "20 tasks for one person give one notice")
	assert.Equal(t, "remediation.tasks_assigned", got[0].Message.Code)
	assert.EqualValues(t, keys, got[0].Message.Params["count"])
	assert.True(t, strings.HasPrefix(got[0].URL, "/remediation/tasks?view=mine"), got[0].URL)
	assert.Empty(t, n.forUser(clicker, shared.ID{}))
}

func TestTaskOwnerNotice_AcceptOne(t *testing.T) {
	r, clicker, n := newNoticeRig(t)
	r.keyed(r.assetA, djangoKey, "P0")
	ids := r.acceptFor(clicker, r.member, 1)
	res, err := r.sug.AcceptMany(r.adminCtx(), r.tenant, ids, &clicker, auditapp.AuditContext{})
	require.NoError(t, err)
	require.Empty(t, res[0].Error)
	got := n.forUser(r.member, r.group)
	require.Len(t, got, 1)
	assert.Equal(t, "remediation.task_assigned", got[0].Message.Code)
	require.NotNil(t, got[0].ResourceID)
	assert.Equal(t, res[0].Result.TaskIDs[0], *got[0].ResourceID)
}

func TestTaskOwnerNotice_Team(t *testing.T) {
	r, clicker, n := newNoticeRig(t)
	r.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, r.group.String(), r.member.String())
	r.keyed(r.assetA, djangoKey, "P0")
	r.run()
	sg := r.list(r.adminCtx())[0]
	_, err := r.sug.Accept(r.adminCtx(), remediationapp.AcceptInput{TenantID: r.tenant, ID: sg.ID, Version: sg.Version, ActorID: &clicker,
		Owners: []remediationapp.PartitionOwner{{Index: 0, GroupID: &r.group}}}, auditapp.AuditContext{})
	require.NoError(t, err)
	assert.Len(t, n.forUser(r.member, r.group), 1)
}

// A membership that has run out is no membership.
func TestTaskOwnerNotice_NotToAnExpiredTeamMember(t *testing.T) {
	r, clicker, n := newNoticeRig(t)
	r.exec(`INSERT INTO group_members (group_id, user_id, expires_at) VALUES ($1, $2, now() - interval '1 day')`,
		r.group.String(), r.member.String())
	r.keyed(r.assetA, djangoKey, "P0")
	r.run()
	sg := r.list(r.adminCtx())[0]
	_, err := r.sug.Accept(r.adminCtx(), remediationapp.AcceptInput{TenantID: r.tenant, ID: sg.ID, Version: sg.Version, ActorID: &clicker,
		Owners: []remediationapp.PartitionOwner{{Index: 0, GroupID: &r.group}}}, auditapp.AuditContext{})
	require.NoError(t, err)
	assert.Empty(t, n.forUser(r.member, r.group))
}

func TestTaskOwnerNotice_NotToTheActorOrOutsideScope(t *testing.T) {
	r, clicker, n := newNoticeRig(t)
	// Self-assigned.
	r.keyed(r.assetA, djangoKey, "P0")
	ids := r.acceptFor(clicker, clicker, 1)
	_, err := r.sug.AcceptMany(r.adminCtx(), r.tenant, ids, &clicker, auditapp.AuditContext{})
	require.NoError(t, err)
	assert.Empty(t, n.got, "nobody is told about their own act")

	// The restricted member holds assetA only.
	r.keyed(r.assetB, "upgrade:pypi:flask:3.0.0", "P0")
	ids = r.acceptFor(clicker, r.member, 1)
	res, err := r.sug.AcceptMany(r.adminCtx(), r.tenant, ids, &clicker, auditapp.AuditContext{})
	require.NoError(t, err)
	require.Empty(t, res[0].Error)
	assert.Empty(t, n.forUser(r.member, r.group), "a person who can read no finding of the task is not told")
}

func TestTaskOwnerNotice_ReopenedAndOnePrefix(t *testing.T) {
	r, _, n := newNoticeRig(t)
	ctx := r.adminCtx()
	f := r.finding(r.assetA, "new", nil)
	task, err := r.svc.CreateTask(ctx, remediationapp.CreateTaskInput{TenantID: r.tenant, ActorID: &r.admin, Title: "Upgrade django",
		FindingIDs: []shared.ID{f}, AssigneeUserID: &r.member}, auditapp.AuditContext{})
	require.NoError(t, err)

	current := task.ID
	for round := range 3 {
		r.setStatus(f, "resolved", "covered_scan")
		_, err = r.svc.Reconcile(context.Background())
		require.NoError(t, err)
		n.got = nil
		r.setStatus(f, "confirmed", "")
		_, err = r.svc.Reconcile(context.Background())
		require.NoError(t, err)

		var next, title string
		require.NoError(t, r.db.QueryRowContext(context.Background(), `SELECT id, title FROM remediation_tasks WHERE tenant_id = $1 AND regression_of = $2`,
			r.tenant.String(), current.String()).Scan(&next, &title))
		assert.Equal(t, "Regression: Upgrade django", title, "round %d", round)
		current, err = shared.IDFromString(next)
		require.NoError(t, err)

		got := n.forUser(r.member, r.group)
		require.Len(t, got, 1, "round %d: the old assignee is told", round)
		assert.Equal(t, "remediation.task_reopened", got[0].Message.Code)
		require.NotNil(t, got[0].ResourceID)
		assert.Equal(t, current, *got[0].ResourceID)
	}
}
