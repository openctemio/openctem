package integration

// The remediation list (docs/specs/remediation-list.md): the order and the
// reason each row is above the next one, the views, the filters and the
// search by place. Everything is computed over the findings the reader may
// see. Through the real HTTP handler.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type rlWhy struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Days  int    `json:"days"`
	Count int    `json:"count"`
}

type rlRow struct {
	ID     string `json:"id"`
	Why    *rlWhy `json:"why_urgent"`
	Counts struct {
		Total int `json:"total"`
	} `json:"counts"`
}

type rlPage struct {
	Data  []rlRow `json:"data"`
	Total int     `json:"total"`
}

func (p rlPage) ids() []shared.ID {
	out := []shared.ID{}
	for _, r := range p.Data {
		out = append(out, shared.MustIDFromString(r.ID))
	}
	return out
}

func (p rlPage) why() []string {
	out := []string{}
	for _, r := range p.Data {
		if r.Why == nil {
			out = append(out, "")
			continue
		}
		out = append(out, r.Why.Code)
	}
	return out
}

var rlWriter = []string{permission.RemediationRead.String(), permission.RemediationWrite.String(), permission.FindingsRead.String()}

// listReq reads the list as user and returns the status and the body.
func (r *rtRig) listReq(ctx context.Context, user shared.ID, query string, perms []string) (int, rlPage, string) {
	r.t.Helper()
	h := handler.NewRemediationTaskHandler(r.svc, logger.NewNop())
	ctx = context.WithValue(ctx, middleware.TenantIDKey, r.tenant.String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, user.String())
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/remediation/tasks?"+query, nil))
	require.Less(r.t, rec.Code, 500, rec.Body.String())
	var out rlPage
	if rec.Code == http.StatusOK {
		require.NoError(r.t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	}
	return rec.Code, out, rec.Body.String()
}

// asAdmin reads the list as the administrator.
func (r *rtRig) asAdmin(query string) rlPage {
	r.t.Helper()
	code, page, body := r.listReq(r.adminCtx(), r.admin, query, rlWriter)
	require.Equal(r.t, http.StatusOK, code, body)
	return page
}

// asMember reads the list as the member restricted to assetA.
func (r *rtRig) asMember(query string) rlPage {
	r.t.Helper()
	code, page, body := r.listReq(r.memberCtx(), r.member, query, rlWriter)
	require.Equal(r.t, http.StatusOK, code, body)
	return page
}

// classed adds an open finding with a priority class ("" = unclassified).
func (r *rtRig) classed(asset shared.ID, class, severity string, sla *time.Time) shared.ID {
	r.t.Helper()
	id := r.findingIn(r.tenant, asset, "new", severity, sla)
	if class != "" {
		r.exec(`UPDATE findings SET priority_class = $2 WHERE id = $1`, id.String(), class)
	}
	return id
}

// recompute is the background recompute over these tasks.
func (r *rtRig) recompute(ids ...shared.ID) {
	r.t.Helper()
	require.NoError(r.t, r.repo.Recompute(context.Background(), r.tenant, ids, nil))
}

func TestRemediationList_EqualRowsHaveNoReason(t *testing.T) {
	r := newRTRig(t)
	sla := time.Now().UTC().Add(30 * 24 * time.Hour)
	var tasks []shared.ID
	for range 18 {
		tasks = append(tasks, r.task("same", r.classed(r.assetA, "P2", "high", &sla)))
	}
	r.recompute(tasks...)

	first := r.asAdmin("view=decide&per_page=100")
	require.Len(t, first.Data, 18)
	assert.Equal(t, make([]string, 18), first.why(), "equal rows say nothing")
	assert.Equal(t, first.ids(), r.asAdmin("view=decide&per_page=100").ids(), "two calls, one order")
	var paged []shared.ID
	for _, p := range []string{"1", "2", "3", "4"} {
		paged = append(paged, r.asAdmin("view=decide&per_page=5&page="+p).ids()...)
	}
	assert.Equal(t, first.ids(), paged, "pages do not repeat or skip a task")
}

func TestRemediationList_OrderAndReason(t *testing.T) {
	r := newRTRig(t)
	now := time.Now().UTC()
	future, past := now.Add(30*24*time.Hour), now.Add(-50*time.Hour)

	exploited := r.classed(r.assetA, "P1", "high", &future)
	r.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, exploited.String())

	p0 := r.task("p0", r.classed(r.assetA, "P0", "critical", &future))
	expl := r.task("p1 exploited", exploited)
	plain := r.task("p1", r.classed(r.assetA, "P1", "high", &future))
	blocked := r.task("p1 blocked", r.classed(r.assetA, "P1", "high", &future))
	unclassed := r.task("unclassified", r.classed(r.assetA, "", "high", &future))
	overdue := r.task("p2 overdue", r.classed(r.assetA, "P2", "high", &past))
	later := r.task("p3", r.classed(r.assetA, "P3", "low", &future))
	lowNoClass := r.task("unclassified low", r.classed(r.assetA, "", "low", &future))
	r.recompute(p0, expl, plain, blocked, unclassed, overdue, later, lowNoClass)
	r.exec(`UPDATE remediation_tasks SET blocked = true WHERE id = $1`, blocked.String())

	page := r.asAdmin("view=decide")
	assert.Equal(t, []shared.ID{p0, expl, plain, blocked, unclassed, overdue, later, lowNoClass}, page.ids(),
		"level first (a P2 overdue stays under a P1), then exploited, then not blocked")
	assert.Equal(t, []string{"priority", "exploited", "not_blocked", "priority", "priority", "priority", "priority", ""}, page.why())
	require.NotNil(t, page.Data[0].Why)
	assert.Equal(t, "P0", page.Data[0].Why.Level)
	require.NotNil(t, page.Data[3].Why)
	assert.Equal(t, "P1", page.Data[3].Why.Level)
	require.NotNil(t, page.Data[4].Why)
	assert.Equal(t, "unclassified", page.Data[4].Why.Level)

	// The last row of a page says why it is above the first of the next one.
	assert.Equal(t, []string{"priority", "exploited"}, r.asAdmin("view=decide&per_page=2").why())
}

func TestRemediationList_DeadlineSizePublicRepository(t *testing.T) {
	r := newRTRig(t)
	now := time.Now().UTC()
	future, past := now.Add(30*24*time.Hour), now.Add(-50*time.Hour)

	repo := func(visibility string) shared.ID {
		id := shared.NewID()
		r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'repository', 'private', 'medium')`,
			id.String(), r.tenant.String(), "rl-"+visibility+"-"+id.String())
		r.exec(`INSERT INTO asset_repositories (asset_id, visibility) VALUES ($1, $2)`, id.String(), visibility)
		return id
	}
	secret := func(asset shared.ID) shared.ID {
		id := r.classed(asset, "P1", "high", &future)
		r.exec(`UPDATE findings SET finding_type = 'secret', source = 'secret' WHERE id = $1`, id.String())
		return id
	}

	pub := r.task("public key", secret(repo("public")))
	priv := r.task("private key", secret(repo("private")))
	late := r.task("late", r.classed(r.assetA, "P1", "high", &past))
	two := r.task("two", r.classed(r.assetA, "P1", "high", &future), r.classed(r.assetA, "P1", "high", &future))
	r.recompute(pub, priv, late, two)

	page := r.asAdmin("view=decide")
	require.Equal(t, []shared.ID{pub, late, two, priv}, page.ids())
	assert.Equal(t, []string{"public_repository", "overdue", "closes_more", ""}, page.why())
	require.NotNil(t, page.Data[1].Why)
	assert.Equal(t, 2, page.Data[1].Why.Days)
	require.NotNil(t, page.Data[2].Why)
	assert.Equal(t, 2, page.Data[2].Why.Count)
}

// A finding the reader may not see changes nothing they read: not the place of
// the row, not its reason, not its count.
func TestRemediationList_LimitedPersonSeesOnlyTheirFindings(t *testing.T) {
	r := newRTRig(t)
	now := time.Now().UTC()
	future, past := now.Add(30*24*time.Hour), now.Add(-100*time.Hour)

	hidden := r.classed(r.assetB, "P0", "critical", &past)
	r.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, hidden.String())
	mixed := r.task("mixed", r.classed(r.assetA, "P2", "high", &future), hidden)
	plain := r.task("plain", r.classed(r.assetA, "P1", "high", &future))
	r.task("not mine", r.classed(r.assetB, "P0", "critical", &past))
	r.recompute(mixed, plain)

	admin := r.asAdmin("view=decide")
	require.Len(t, admin.Data, 3)

	got := r.asMember("view=decide")
	require.Equal(t, []shared.ID{plain, mixed}, got.ids(), "the hidden P0 does not lift the task")
	assert.Equal(t, []string{"priority", ""}, got.why())
	assert.Equal(t, "P1", got.Data[0].Why.Level)
	assert.Equal(t, 1, got.Data[1].Counts.Total)
	assert.Equal(t, 2, got.Total, "the count is of the rows they see")

	over := r.asMember("view=decide&overdue=true")
	assert.Empty(t, over.ids(), "a hidden overdue finding makes nothing overdue")
	assert.Zero(t, over.Total)
	assert.Len(t, r.asAdmin("view=decide&overdue=true").ids(), 2)
}

func TestRemediationList_SearchByPlace(t *testing.T) {
	r := newRTRig(t)
	seen := r.at(r.finding(r.assetA, "new", nil), "src/visible/handler.go", 3)
	unseen := r.at(r.finding(r.assetB, "new", nil), "src/concealed/secrets.go", 9)
	r.exec(`UPDATE findings SET cve_id = 'CVE-2026-55501' WHERE id = $1`, unseen.String())
	a := r.task("first", seen)
	b := r.task("second", unseen)
	mixed := r.task("third", r.finding(r.assetA, "new", nil), r.at(r.finding(r.assetB, "new", nil), "src/concealed/other.go", 1))

	find := func(page rlPage) []shared.ID { return page.ids() }
	q := func(s string) string { return "search=" + url.QueryEscape(s) }

	assert.Equal(t, []shared.ID{a}, find(r.asAdmin(q("visible/handler"))))
	assert.ElementsMatch(t, []shared.ID{b, mixed}, find(r.asAdmin(q("src/concealed"))))
	assert.Equal(t, []shared.ID{b}, find(r.asAdmin(q("cve-2026-55501"))))
	assert.ElementsMatch(t, []shared.ID{b, mixed}, find(r.asAdmin(q(r.assetName(r.assetB)))))

	for _, s := range []string{"src/concealed", "cve-2026-55501", r.assetName(r.assetB)} {
		got := r.asMember(q(s))
		assert.Empty(t, got.ids(), s)
		assert.Zero(t, got.Total, s)
	}
	assert.Equal(t, []shared.ID{a}, find(r.asMember(q("visible/handler"))))

	// Without findings:read the place is not searched.
	code, page, body := r.listReq(r.adminCtx(), r.member, q("src/concealed"), []string{permission.RemediationRead.String()})
	require.Equal(t, http.StatusOK, code, body)
	assert.Empty(t, page.ids())
}

func TestRemediationList_ViewsAndFilters(t *testing.T) {
	r := newRTRig(t)
	open := r.task("open", r.finding(r.assetA, "new", nil))
	assigned := r.task("assigned", r.finding(r.assetA, "new", nil))
	teamed := r.task("teamed", r.finding(r.assetA, "new", nil))
	fixed := r.finding(r.assetA, "new", nil)
	done := r.task("done", fixed)
	r.exec(`UPDATE remediation_tasks SET assignee_user_id = $2 WHERE id = $1`, assigned.String(), r.member.String())
	r.exec(`UPDATE remediation_tasks SET assignee_group_id = $2 WHERE id = $1`, teamed.String(), r.group.String())
	r.setStatus(fixed, "resolved", "covered_scan")
	r.recompute(open, assigned, teamed, done)

	assert.ElementsMatch(t, []shared.ID{open}, r.asAdmin("view=decide").ids())
	assert.ElementsMatch(t, []shared.ID{assigned, teamed}, r.asAdmin("view=doing").ids())
	assert.ElementsMatch(t, []shared.ID{done}, r.asAdmin("view=done").ids())
	assert.ElementsMatch(t, []shared.ID{open, done}, r.asAdmin("unassigned=true").ids())

	sast := r.finding(r.assetA, "new", nil)
	r.exec(`UPDATE findings SET source = 'sast' WHERE id = $1`, sast.String())
	code := r.task("code", sast)
	assert.Equal(t, []shared.ID{code}, r.asAdmin("source=sast").ids())
	assert.Len(t, r.asAdmin("source=sast,sca").ids(), 5)

	status, _, _ := r.listReq(r.adminCtx(), r.admin, "source=nonsense", rlWriter)
	assert.Equal(t, http.StatusBadRequest, status)
	status, _, _ = r.listReq(r.adminCtx(), r.admin, "view=everything", rlWriter)
	assert.Equal(t, http.StatusBadRequest, status)

	// Who may not assign has no "decide" view.
	reader := []string{permission.RemediationRead.String(), permission.FindingsRead.String()}
	status, _, body := r.listReq(r.memberCtx(), r.member, "view=decide", reader)
	assert.Equal(t, http.StatusForbidden, status, body)
	status, got, body := r.listReq(r.memberCtx(), r.member, "view=doing", reader)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, len(got.Data), got.Total)
}

func TestRemediationList_OtherTenant(t *testing.T) {
	r := newRTRig(t)
	r.exec(`UPDATE findings SET file_path = 'src/theirs/only.go' WHERE id = $1`, r.otherF.String())
	r.task("ours", r.finding(r.assetA, "new", nil))
	for _, q := range []string{"search=theirs", "search=rt-other.example.com", "view=decide&search=theirs"} {
		page := r.asAdmin(q)
		assert.Empty(t, page.ids(), q)
		assert.Zero(t, page.Total, q)
	}
}

// A task without its order figures (made before the upgrade) is picked up by
// the background recompute.
func TestRemediationList_UnfilledTasksAreRecomputed(t *testing.T) {
	r := newRTRig(t)
	id := r.task("old", r.finding(r.assetA, "new", nil))
	r.exec(`UPDATE remediation_tasks SET top_priority = NULL, recomputed_at = now() + interval '1 day' WHERE id = $1`, id.String())

	refs, err := r.repo.StaleTasksForPlatform(context.Background(), 100000, nil)
	require.NoError(t, err)
	found := false
	for _, ref := range refs {
		found = found || ref.TaskID == id
	}
	assert.True(t, found)
	require.Len(t, r.asAdmin("view=decide").ids(), 1, "an unfilled task is listed")
}

// A source is a fact about the findings, so filtering by it reads findings.
func TestRemediationList_SourceNeedsFindingsRead(t *testing.T) {
	r := newRTRig(t)
	id := r.task("one", r.finding(r.assetA, "new", nil))
	noFindings := []string{permission.RemediationRead.String(), permission.RemediationWrite.String()}

	status, _, body := r.listReq(r.adminCtx(), r.admin, "source=sca", noFindings)
	assert.Equal(t, http.StatusForbidden, status, body)

	// The urgency order stays, without the reason.
	status, got, body := r.listReq(r.adminCtx(), r.admin, "sort=urgency", noFindings)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, []shared.ID{id}, got.ids())
	assert.NotContains(t, body, "why_urgent")
}

// After the upgrade the urgency columns of closed tasks are empty, so the
// background reconcile recomputes them. That says nothing to anyone.
func TestRemediationList_BackfillOfClosedTasksIsQuiet(t *testing.T) {
	r := newRTRig(t)
	n := &taskNotices{}
	var ids []shared.ID
	for _, verification := range []string{"covered_scan", "none"} {
		f := r.finding(r.assetA, "new", nil)
		id := r.task("closed "+verification, f)
		r.exec(`UPDATE remediation_tasks SET assignee_user_id = $2 WHERE id = $1`, id.String(), r.member.String())
		r.setStatus(f, "resolved", verification)
		r.recompute(id)
		ids = append(ids, id)
	}
	// As stored before the upgrade, and closed long ago.
	for _, id := range ids {
		r.exec(`UPDATE findings SET updated_at = now() - interval '90 days' WHERE id IN
			(SELECT finding_id FROM remediation_task_members WHERE task_id = $1)`, id.String())
		r.exec(`UPDATE remediation_tasks SET top_priority = NULL, closed_at = now() - interval '90 days',
			recomputed_at = now() - interval '80 days', updated_at = now() - interval '80 days' WHERE id = $1`, id.String())
	}
	snapshot := func() []string {
		var out []string
		for _, id := range ids {
			var s string
			require.NoError(t, r.db.QueryRowContext(context.Background(), `SELECT concat_ws('|', t.state, t.version, t.closed_at, t.updated_at,
				(SELECT count(*) FROM remediation_task_events e WHERE e.task_id = t.id),
				(SELECT count(*) FROM remediation_tasks x WHERE x.tenant_id = t.tenant_id))
				FROM remediation_tasks t WHERE t.id = $1`, id.String()).Scan(&s))
			out = append(out, s)
		}
		return out
	}
	filled := func() (c int) {
		require.NoError(t, r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1 AND top_priority IS NOT NULL`,
			r.tenant.String()).Scan(&c))
		return c
	}
	before := snapshot()
	assert.True(t, strings.HasPrefix(before[0], "done|"), before[0])
	assert.True(t, strings.HasPrefix(before[1], "closed_unverified|"), before[1])
	r.svc.SetNotifier(n)
	au := &ownerAudit{}
	r.svc.SetAuditLogger(au)

	for filled() < len(ids) {
		done, err := r.svc.Reconcile(context.Background())
		require.NoError(t, err)
		require.NotZero(t, done, "the closed tasks were never picked")
	}

	assert.Equal(t, before, snapshot())
	assert.Empty(t, n.got, "no notice")
	assert.Empty(t, au.events, "no audit entry")
}
