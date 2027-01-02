package integration

// Bulk edit of remediation tasks: each task goes through the same update as
// one edit, with its own result; the assignee gets one notice.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type rlBulk struct {
	Updated int `json:"updated"`
	Failed  int `json:"failed"`
	Results []struct {
		ID      string `json:"id"`
		OK      bool   `json:"ok"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Version int    `json:"version"`
	} `json:"results"`
	Error struct{} `json:"-"`
}

func bulkBody(t *testing.T, fields map[string]any, ids ...shared.ID) string {
	t.Helper()
	tasks := make([]map[string]any, len(ids))
	for i, id := range ids {
		tasks[i] = map[string]any{"id": id.String(), "version": 1}
	}
	body := map[string]any{"tasks": tasks}
	for k, v := range fields {
		body[k] = v
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return string(b)
}

func bulk(t *testing.T, svc *remediationapp.TaskService, ctx context.Context, tenant, user shared.ID, body string, perms ...string) (int, rlBulk, string) {
	t.Helper()
	h := handler.NewRemediationTaskHandler(svc, logger.NewNop())
	ctx = context.WithValue(ctx, middleware.TenantIDKey, tenant.String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, user.String())
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	rec := httptest.NewRecorder()
	h.BulkUpdate(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/remediation/tasks/bulk", strings.NewReader(body)))
	require.Less(t, rec.Code, 500, rec.Body.String())
	var out rlBulk
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	}
	return rec.Code, out, rec.Body.String()
}

func (r *ownerRig) tasks(n int, asset shared.ID) []shared.ID {
	r.t.Helper()
	ids := make([]shared.ID, n)
	for i := range ids {
		ids[i] = r.task("bulk", r.finding(asset, "new", nil))
	}
	return ids
}

func (r *ownerRig) assigned(ids ...shared.ID) int {
	r.t.Helper()
	var n int
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	require.NoError(r.t, r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM remediation_tasks WHERE id = ANY($1::uuid[]) AND assignee_user_id IS NOT NULL`,
		"{"+strings.Join(raw, ",")+"}").Scan(&n))
	return n
}

func TestRemediationBulk_EachTaskItsOwnResultAndOneNotice(t *testing.T) {
	r := newOwnerRig(t)
	n := &taskNotices{}
	r.svc.SetNotifier(n)
	ids := r.tasks(7, r.assetA)
	stale := r.task("changed since", r.finding(r.assetA, "new", nil))
	r.exec(`UPDATE remediation_tasks SET version = 9 WHERE id = $1`, stale.String())
	closed := r.task("closed", r.finding(r.assetA, "new", nil))
	r.exec(`UPDATE remediation_tasks SET state = 'done' WHERE id = $1`, closed.String())
	unknown := shared.NewID()

	all := append(append([]shared.ID{}, ids...), stale, closed, unknown)
	code, out, body := bulk(t, r.svc, r.adminCtx(), r.tenant, r.admin,
		bulkBody(t, map[string]any{"assignee_user_id": r.member.String()}, all...), permission.RemediationWrite.String())
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 7, out.Updated)
	assert.Equal(t, 3, out.Failed)
	require.Len(t, out.Results, 10)
	codes := map[string]string{}
	for _, res := range out.Results {
		if res.OK {
			assert.Equal(t, 2, res.Version)
			continue
		}
		assert.NotEmpty(t, res.Message)
		codes[res.ID] = res.Code
	}
	assert.Equal(t, map[string]string{stale.String(): "version_conflict", closed.String(): "task_closed", unknown.String(): "not_found"}, codes)
	assert.Equal(t, 7, r.assigned(ids...))
	assert.Zero(t, r.assigned(stale, closed))
	assert.Len(t, n.got, 1, "one notice for the whole edit")
	assert.Len(t, r.audit.events, 7, "one audit line per task")
}

func TestRemediationBulk_NoAccessWithoutConsentChangesNothing(t *testing.T) {
	r := newOwnerRig(t)
	seen := r.tasks(8, r.assetA)
	unseen := r.tasks(2, r.assetB)
	all := append(append([]shared.ID{}, seen...), unseen...)
	fields := map[string]any{"assignee_user_id": r.member.String()}
	perms := []string{permission.RemediationWrite.String(), permission.FindingsAssign.String()}

	code, _, body := bulk(t, r.svc, r.adminCtx(), r.tenant, r.admin, bulkBody(t, fields, all...), perms...)
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	assert.Contains(t, body, "OWNER_ACCESS_CONFIRMATION_REQUIRED")
	assert.Contains(t, body, `"tasks":2`)
	assert.Zero(t, r.assigned(all...), "nothing changed")

	// Consent without the right to grant access still changes nothing.
	fields["confirm_owner_access"] = true
	code, _, body = bulk(t, r.svc, r.adminCtx(), r.tenant, r.admin, bulkBody(t, fields, all...), permission.RemediationWrite.String())
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	assert.Zero(t, r.assigned(all...))

	code, out, body := bulk(t, r.svc, r.adminCtx(), r.tenant, r.admin, bulkBody(t, fields, all...), perms...)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 10, out.Updated)
	assert.Equal(t, 10, r.assigned(all...))
}

func TestRemediationBulk_LimitedPersonAndOtherTenant(t *testing.T) {
	r := newOwnerRig(t)
	mine := r.task("mine", r.finding(r.assetA, "new", nil))
	mixed := r.task("mixed", r.finding(r.assetA, "new", nil), r.finding(r.assetB, "new", nil))
	theirs := r.task("theirs", r.finding(r.assetB, "new", nil))

	code, out, body := bulk(t, r.svc, r.memberCtx(), r.tenant, r.member,
		bulkBody(t, map[string]any{"deadline": "2031-01-02T00:00:00Z"}, mine, mixed, theirs), permission.RemediationWrite.String())
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 1, out.Updated)
	codes := map[string]string{}
	for _, res := range out.Results {
		codes[res.ID] = res.Code
	}
	assert.Equal(t, map[string]string{mine.String(): "", mixed.String(): "hidden_findings", theirs.String(): "not_found"}, codes)

	// Another tenant's call touches nothing here.
	code, out, body = bulk(t, r.svc, r.adminCtx(), r.other, r.admin,
		bulkBody(t, map[string]any{"hold": true}, mine), permission.RemediationWrite.String())
	require.Equal(t, http.StatusOK, code, body)
	assert.Zero(t, out.Updated)
	var held int
	require.NoError(t, r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1 AND manual_state = 'on_hold'`, r.tenant.String()).Scan(&held))
	assert.Zero(t, held)
}

func TestRemediationBulk_Refusals(t *testing.T) {
	r := newOwnerRig(t)
	id := r.task("one", r.finding(r.assetA, "new", nil))
	write := permission.RemediationWrite.String()
	many := make([]shared.ID, 201)
	for i := range many {
		many[i] = shared.NewID()
	}
	for name, body := range map[string]string{
		"no task":       `{"tasks":[],"hold":true}`,
		"no change":     bulkBody(t, nil, id),
		"too many":      bulkBody(t, map[string]any{"hold": true}, many...),
		"unknown field": bulkBody(t, map[string]any{"cancel": true}, id),
		"twice":         bulkBody(t, map[string]any{"hold": true}, id, id),
	} {
		code, _, out := bulk(t, r.svc, r.adminCtx(), r.tenant, r.admin, body, write)
		assert.Equal(t, http.StatusBadRequest, code, name+": "+out)
	}
}

// cancelAfterFirst ends the request's context once the first task is changed,
// as the request timeout or a closed connection would.
type cancelAfterFirst struct {
	auditRecorder
	cancel context.CancelFunc
}

func (c *cancelAfterFirst) LogEvent(ctx context.Context, actx auditapp.AuditContext, ev auditapp.AuditEvent) error {
	defer c.cancel()
	return c.auditRecorder.LogEvent(ctx, actx, ev)
}

// When a bulk change is cut off, the tasks already handed over stay handed
// over, and their new owner is still told.
func TestRemediationBulk_CutOffStillTellsTheNewOwner(t *testing.T) {
	r := newOwnerRig(t)
	n := &taskNotices{}
	r.svc.SetNotifier(n)
	ids := r.tasks(3, r.assetA)
	ctx, cancel := context.WithCancel(r.adminCtx())
	defer cancel()
	r.svc.SetAuditLogger(&cancelAfterFirst{cancel: cancel})

	user := &r.member
	in := remediationapp.BulkUpdateTasksInput{Change: remediationapp.UpdateTaskInput{TenantID: r.tenant, ActorID: &r.admin, AssigneeUserID: &user}}
	for _, id := range ids {
		in.Tasks = append(in.Tasks, remediationapp.BulkTaskItem{ID: id, Version: 1})
	}
	out, err := r.svc.BulkUpdateTasks(ctx, in, auditapp.AuditContext{})
	require.NoError(t, err)
	require.Len(t, out, 3)
	assert.NoError(t, out[0].Err)
	assert.Error(t, out[1].Err)
	assert.Equal(t, 1, r.assigned(ids...))
	assert.Len(t, n.got, 1, "the new owner is told about the task that changed")
}
