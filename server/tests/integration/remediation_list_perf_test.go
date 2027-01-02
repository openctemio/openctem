package integration

// The remediation list: a small one on every run, and on demand one at size,
// 1,000,000 findings, 50,000 tasks, and a person limited to 5,000 of them,
// against a scratch database (it leaves nothing behind but takes minutes):
//
//	REMEDIATION_PERF=1 DATABASE_URL=... go test ./tests/integration -run TestRemediationListPerf -v

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const rlPerfBudget = 300 * time.Millisecond

// rlSmallBudget bounds each request's median on the small list, for every
// caller: a condition checked once per task instead of once per request takes
// several seconds there.
const rlSmallBudget = time.Second

func TestRemediationListPerf(t *testing.T) {
	// A small list on every run; the full size, with its tighter time budget,
	// only by hand. Five tasks an asset, twenty findings a task.
	full := os.Getenv("REMEDIATION_PERF") == "1"
	assets, seenAssets, runs := 500, 100, 4
	if full {
		assets, seenAssets, runs = 10000, 1000, 21
	}
	tasks := assets * 5
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	// Measure as the server connects: DatabaseConfig.DSN turns JIT off, and
	// compiling these statements would otherwise be most of the time.
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		q := u.Query()
		q.Set("jit", "off")
		u.RawQuery = q.Encode()
		dsn = u.String()
	} else {
		dsn += " jit=off"
	}
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	r := newRTRig(t, db)
	tenant := r.tenant.String()

	// Seed without triggers: one transaction on one connection. That, and
	// the statistics below, need an administrator.
	admin := testdb.OpenAdmin(t)
	ctx := context.Background()
	tx, err := admin.BeginTx(ctx, nil)
	require.NoError(t, err)
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := tx.ExecContext(ctx, q, args...)
		require.NoError(t, err, q)
	}
	exec(`SET LOCAL session_replication_role = replica`)
	exec(`CREATE TEMP TABLE p_asset ON COMMIT DROP AS SELECT g AS n, gen_random_uuid() AS id FROM generate_series(1, $1::int) g`, assets)
	exec(`CREATE TEMP TABLE p_task ON COMMIT DROP AS SELECT g AS n, gen_random_uuid() AS id, gen_random_uuid() AS action FROM generate_series(1, $1::int) g`, tasks)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality)
		SELECT id, $1, 'perf-host-' || n || '.example.com', 'repository', 'private',
			CASE WHEN n % 20 = 0 THEN 'critical' ELSE 'medium' END FROM p_asset`, tenant)
	exec(`INSERT INTO asset_repositories (asset_id, visibility) SELECT id, CASE WHEN n % 10 = 0 THEN 'public' ELSE 'private' END FROM p_asset`)
	// Twenty findings a task, five tasks an asset; one task in a hundred
	// holds pentest findings.
	exec(`CREATE TEMP TABLE p_finding ON COMMIT DROP AS SELECT g, (g - 1) / 20 + 1 AS k, gen_random_uuid() AS id FROM generate_series(1, $1::int) g`, tasks*20)
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, finding_type, tool_name, message, title, severity, priority_class,
			fingerprint, status, closure_reason, verification, sla_deadline, is_in_kev, cve_id, file_path)
		SELECT f.id, $1, a.id,
			CASE WHEN f.k % 100 = 7 THEN 'pentest' WHEN f.g % 11 = 0 THEN 'secret' WHEN f.g % 3 = 0 THEN 'sast' ELSE 'sca' END,
			CASE WHEN f.g % 11 = 0 THEN 'secret' ELSE 'vulnerability' END,
			'perf', 'perf finding', 'perf finding',
			(ARRAY['critical','high','medium','low'])[1 + (f.k % 4)],
			CASE WHEN f.k % 13 = 0 THEN NULL ELSE 'P' || (f.k % 4) END,
			f.id::text,
			CASE WHEN f.k % 10 = 0 THEN 'resolved' ELSE 'new' END,
			CASE WHEN f.k % 10 = 0 THEN 'fixed' END,
			CASE WHEN f.k % 10 = 0 THEN 'none' END,
			now() + ((f.g % 400) - 40) * interval '1 day',
			f.g % 5003 = 0,
			'CVE-2025-' || (f.g % 50000),
			'src/pkg' || (f.g % 977) || '/file' || (f.g % 7919) || '.go'
		FROM p_finding f
		JOIN p_asset a ON a.n = (f.k - 1) / 5 + 1`, tenant)
	exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin)
		SELECT action, $1, 'perf-' || n, 'upgrade', 'Upgrade package ' || n, 'manual' FROM p_task`, tenant)
	exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, title, assignee_user_id, recomputed_at)
		SELECT id, $1, action, 'Upgrade package ' || n, CASE WHEN n % 3 = 0 THEN $2::uuid END, now() - interval '1 day' FROM p_task`,
		tenant, r.admin.String())
	exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		SELECT $1, t.id, f.id, 'primary', 'manual' FROM p_finding f JOIN p_task t ON t.n = f.k`, tenant)
	// The person is limited to the first assets: 5,000 tasks at full size.
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id)
		SELECT $1, $2, id FROM p_asset WHERE n <= $3::int`, r.member.String(), tenant, seenAssets)
	require.NoError(t, tx.Commit())

	// A running platform has statistics for its tables; a bulk seed has
	// none until they are analyzed.
	for _, tb := range []string{"findings", "assets", "asset_repositories", "remediation_tasks", "remediation_task_members"} {
		_, err := admin.ExecContext(ctx, `ANALYZE `+tb)
		require.NoError(t, err)
	}
	// The recompute fills the columns, as it does on a running platform.
	ids := []shared.ID{}
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM remediation_tasks WHERE tenant_id = $1`, tenant)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id shared.ID
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	start := time.Now()
	for i := 0; i < len(ids); i += 500 {
		r.recompute(ids[i:min(i+500, len(ids))]...)
	}
	t.Logf("recompute of %d tasks in batches of 500: %s", len(ids), time.Since(start).Round(time.Second))
	for _, tb := range []string{"findings", "assets", "asset_repositories", "remediation_tasks", "remediation_actions", "remediation_task_members", "user_accessible_assets"} {
		_, err := admin.ExecContext(ctx, `VACUUM ANALYZE `+tb)
		require.NoError(t, err)
	}

	// A member with no scope rows of their own: only the pentest rule applies.
	other := rtAs(context.Background(), datascope.Caller{UserID: r.admin.String()})
	callers := []struct {
		name string
		ctx  context.Context
		user shared.ID
	}{
		{"administrator", r.adminCtx(), r.admin},
		{"limited to some assets", r.memberCtx(), r.member},
		{"member, no scope", other, r.admin},
	}
	queries := []string{
		"", "view=decide", "view=decide&page=20", "view=doing", "view=done", "view=decide&overdue=true",
		"view=decide&source=sast", "view=decide&unassigned=true&per_page=100",
		"view=decide&search=package+4242", "view=decide&search=CVE-2025-12345", "view=decide&search=file123.go",
		"view=decide&search=perf-host-42.",
	}
	for _, c := range callers {
		for _, q := range queries {
			took := make([]time.Duration, 0, 20)
			total := 0
			for i := range runs {
				s := time.Now()
				code, page, body := r.listReq(c.ctx, c.user, q, rlWriter)
				d := time.Since(s)
				require.Equal(t, http.StatusOK, code, body)
				total = page.Total
				if i > 0 {
					took = append(took, d)
				}
				// A slow case is measured a few times, not twenty.
				if i == 3 && d > 3*time.Second {
					break
				}
			}
			slices.Sort(took)
			p95 := took[(len(took)*95+99)/100-1]
			t.Logf("PERF | %-22s | %-40s | rows %6d | p50 %5d ms | p95 %5d ms", c.name, q, total,
				took[len(took)/2].Milliseconds(), p95.Milliseconds())
			if !full {
				assert.Less(t, took[len(took)/2], rlSmallBudget, "%s %s", c.name, q)
			}
			if full && q != "" {
				assert.Less(t, p95, rlPerfBudget, "%s %s", c.name, q)
			}
		}
	}
	measureBulk(t, r, seenAssets*5)
}

// measureBulk times one owner change of 200 tasks, the most one request
// takes: for tasks the new owner already sees, and for tasks whose findings
// the change gives them access to.
func measureBulk(t *testing.T, r *rtRig, seenTasks int) {
	t.Helper()
	pdb := &postgres.DB{DB: r.db}
	r.svc.SetAssigneeChecker(postgres.NewAccessControlRepository(pdb))
	enf := datascope.New(postgres.NewDataScopeRepository(pdb), func(ctx context.Context) datascope.Caller {
		c, _ := ctx.Value(rtCallerKey{}).(datascope.Caller)
		return c
	}, logger.NewNop())
	enf.SetAdminLookup(func(_ context.Context, _, userID shared.ID) (bool, error) { return userID == r.admin, nil })
	r.svc.SetDataScope(enf)
	r.svc.SetOwnerAccess(postgres.NewRemediationOwnerAccessRepository(pdb))
	r.svc.SetNotifier(&taskNotices{})

	perms := []string{permission.RemediationWrite.String(), permission.FindingsAssign.String()}
	// Open tasks inside (the first ones) or outside the person's assets.
	for _, c := range []struct{ name, where string }{
		{"owner already sees them", `split_part(t.title, ' ', 3)::int <= $3`},
		{"owner is given access", `split_part(t.title, ' ', 3)::int > $3`},
	} {
		rows, err := r.db.QueryContext(context.Background(), `SELECT t.id, t.version FROM remediation_tasks t WHERE t.tenant_id = $1 AND t.state = 'open'
			AND t.assignee_user_id IS DISTINCT FROM $2::uuid AND `+c.where+` ORDER BY t.id LIMIT 200`,
			r.tenant.String(), r.member.String(), seenTasks)
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		var tasks []map[string]any
		for rows.Next() {
			var id string
			var v int
			require.NoError(t, rows.Scan(&id, &v))
			tasks = append(tasks, map[string]any{"id": id, "version": v})
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		require.Len(t, tasks, 200)
		body, err := json.Marshal(map[string]any{"tasks": tasks, "assignee_user_id": r.member.String(), "confirm_owner_access": true})
		require.NoError(t, err)
		s := time.Now()
		code, out, raw := bulk(t, r.svc, r.adminCtx(), r.tenant, r.admin, string(body), perms...)
		took := time.Since(s)
		require.Equal(t, http.StatusOK, code, raw)
		assert.Equal(t, 200, out.Updated, raw)
		t.Logf("BULK | 200 tasks, %-24s | %d ms", c.name, took.Milliseconds())
		assert.Less(t, took, 15*time.Second, "half the request timeout")
	}
}
