package integration

// A task row says where its work is: the asset and, for one file, the file
// and line. Only over the findings the reader may see, and only for a reader
// who may read findings. Through the real HTTP handler.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type placeJSON struct {
	Asset  string `json:"asset_name"`
	File   string `json:"file_path"`
	Line   int    `json:"line"`
	Assets int    `json:"assets"`
	Files  int    `json:"files"`
	Sample bool   `json:"sample_key"`
}

type placedTask struct {
	ID    string     `json:"id"`
	Place *placeJSON `json:"place"`
}

// at puts a finding in a file.
func (r *rtRig) at(id shared.ID, path string, line int) shared.ID {
	r.exec(`UPDATE findings SET file_path = $2, start_line = $3 WHERE id = $1`, id.String(), path, line)
	return id
}

func (r *rtRig) assetName(id shared.ID) string { return "rt-" + id.String() + ".example.com" }

func (r *rtRig) task(title string, findings ...shared.ID) shared.ID {
	r.t.Helper()
	t, err := r.svc.CreateTask(r.adminCtx(), remediationapp.CreateTaskInput{TenantID: r.tenant, ActorID: &r.admin, Title: title,
		FindingIDs: findings}, auditapp.AuditContext{})
	require.NoError(r.t, err)
	return t.ID
}

func (r *rtRig) serve(ctx context.Context, tenant, user shared.ID, taskID string, perms []string) []byte {
	r.t.Helper()
	h := handler.NewRemediationTaskHandler(r.svc, logger.NewNop())
	ctx = context.WithValue(ctx, middleware.TenantIDKey, tenant.String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, user.String())
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	rec := httptest.NewRecorder()
	if taskID == "" {
		h.List(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/remediation/tasks?per_page=100", nil))
	} else {
		rc := chi.NewRouteContext()
		rc.URLParams.Add("task_id", taskID)
		h.Get(rec, httptest.NewRequestWithContext(context.WithValue(ctx, chi.RouteCtxKey, rc), http.MethodGet, "/", nil))
	}
	require.Less(r.t, rec.Code, 500, rec.Body.String())
	return rec.Body.Bytes()
}

// rows lists the tasks as user holding perms, by task id.
func (r *rtRig) rows(ctx context.Context, user shared.ID, perms ...string) (map[shared.ID]*placeJSON, string) {
	r.t.Helper()
	body := r.serve(ctx, r.tenant, user, "", perms)
	var out struct {
		Data []placedTask `json:"data"`
	}
	require.NoError(r.t, json.Unmarshal(body, &out), string(body))
	m := map[shared.ID]*placeJSON{}
	for _, t := range out.Data {
		m[shared.MustIDFromString(t.ID)] = t.Place
	}
	return m, string(body)
}

var readBoth = []string{permission.RemediationRead.String(), permission.FindingsRead.String()}

func TestRemediationTaskPlace_ShapesAndPermission(t *testing.T) {
	r := newRTRig(t)
	one := r.task("Rotate", r.at(r.finding(r.assetA, "new", nil), "src/auth/token.ts", 42))
	twin := r.task("Rotate", r.at(r.finding(r.assetA, "new", nil), "deploy/env.yaml", 7))
	noFile := r.task("Patch", r.finding(r.assetA, "new", nil))
	twoFiles := r.task("Many files", r.at(r.finding(r.assetA, "new", nil), "a.go", 1), r.at(r.finding(r.assetA, "new", nil), "b.go", 2))
	twoAssets := r.task("Many assets", r.at(r.finding(r.assetA, "new", nil), "a.go", 1), r.at(r.finding(r.assetB, "new", nil), "b.go", 2))

	got, _ := r.rows(r.adminCtx(), r.admin, readBoth...)
	assert.Equal(t, &placeJSON{Asset: r.assetName(r.assetA), File: "src/auth/token.ts", Line: 42, Assets: 1, Files: 1}, got[one])
	assert.Equal(t, &placeJSON{Asset: r.assetName(r.assetA), File: "deploy/env.yaml", Line: 7, Assets: 1, Files: 1}, got[twin])
	assert.Equal(t, &placeJSON{Asset: r.assetName(r.assetA), Assets: 1}, got[noFile])
	require.NotNil(t, got[twoFiles])
	assert.Equal(t, 2, got[twoFiles].Files)
	require.NotNil(t, got[twoAssets])
	assert.Equal(t, 2, got[twoAssets].Assets)

	// The task page has the same.
	var page placedTask
	require.NoError(t, json.Unmarshal(r.serve(r.adminCtx(), r.tenant, r.admin, one.String(), readBoth), &page))
	assert.Equal(t, got[one], page.Place)

	// Remediation read alone shows no place.
	only := []string{permission.RemediationRead.String()}
	got, body := r.rows(r.adminCtx(), r.member, only...)
	require.Contains(t, got, one)
	assert.NotContains(t, body, "token.ts")
	assert.NotContains(t, body, `"place"`)
	assert.NotContains(t, string(r.serve(r.adminCtx(), r.tenant, r.member, one.String(), only)), `"place"`)
}

func TestRemediationTaskPlace_OnlyWhatTheReaderSees(t *testing.T) {
	r := newRTRig(t)
	sla := func() shared.ID { return r.at(r.finding(r.assetA, "new", nil), "mine/app.go", 3) }
	// The finding outside the member's scope is the one that would represent
	// the task (earliest deadline).
	hidden := r.at(r.finding(r.assetB, "new", nil), "theirs/secret-place.go", 9)
	r.exec(`UPDATE findings SET sla_deadline = now() WHERE id = $1`, hidden.String())
	mixed := r.task("Mixed", sla(), hidden)

	got, body := r.rows(r.memberCtx(), r.member, readBoth...)
	assert.Equal(t, &placeJSON{Asset: r.assetName(r.assetA), File: "mine/app.go", Line: 3, Assets: 1, Files: 1}, got[mixed])
	assert.NotContains(t, body, "secret-place")
	assert.NotContains(t, body, r.assetName(r.assetB))

	// A pentest finding of a campaign the reader is not in.
	campaign, pen := shared.NewID(), shared.NewID()
	r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, tlp) VALUES ($1, $2, 'rt campaign', 'amber')`, campaign.String(), r.tenant.String())
	r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status, pentest_campaign_id, file_path, sla_deadline)
		VALUES ($1::uuid, $2, $3, 'pentest', 'manual', 'm', 't', 'high', $1::text, 'confirmed', $4, 'pentest/only.go', now())`,
		pen.String(), r.tenant.String(), r.assetA.String(), campaign.String())
	r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`,
		r.tenant.String(), mixed.String(), pen.String())
	got, body = r.rows(r.memberCtx(), r.member, readBoth...)
	assert.Equal(t, 1, got[mixed].Files)
	assert.NotContains(t, body, "pentest/only.go")

	// Another organization's task id is not found and says nothing.
	body2 := r.serve(r.adminCtx(), r.other, r.admin, mixed.String(), readBoth)
	assert.NotContains(t, string(body2), "app.go")
	assert.NotContains(t, string(body2), `"place"`)
}

func TestRemediationTaskPlace_PathIsOneSafeLine(t *testing.T) {
	r := newRTRig(t)
	const token = "ghp_Zx8Kq2LmN7vR4tYw1PcB9dFh3JsA6uEo0iGk"
	bad := r.task("Rotate", r.at(r.finding(r.assetA, "new", nil), "conf/"+token+"/a\nb\x1b.env", 1))
	long := r.task("Long", r.at(r.finding(r.assetA, "new", nil), strings.Repeat("dir/", 500)+"end.go", 1))
	got, body := r.rows(r.adminCtx(), r.admin, readBoth...)
	assert.NotContains(t, body, token[4:20])
	require.NotNil(t, got[bad])
	assert.Contains(t, got[bad].File, "conf/[hidden]/")
	assert.NotContains(t, got[bad].File, "\n")
	assert.NotContains(t, got[bad].File, "\x1b")
	assert.LessOrEqual(t, len([]rune(got[long].File)), 400)
}

// A task says "looks like a sample key" only when every finding of it does.
// The mark changes nothing else: the task stays open with its deadline.
func TestRemediationTaskPlace_SampleKey(t *testing.T) {
	r := newRTRig(t)
	mark := func(id shared.ID) shared.ID {
		r.exec(`UPDATE findings SET metadata = '{"_secret_facts":{"placeholder":true}}' WHERE id = $1`, id.String())
		return id
	}
	sample := r.task("Sample", mark(r.at(r.finding(r.assetA, "new", nil), "a.env", 1)))
	mixed := r.task("Mixed", mark(r.at(r.finding(r.assetA, "new", nil), "a.env", 2)), r.at(r.finding(r.assetA, "new", nil), "a.env", 3))
	got, _ := r.rows(r.adminCtx(), r.admin, readBoth...)
	require.NotNil(t, got[sample])
	assert.True(t, got[sample].Sample)
	require.NotNil(t, got[mixed])
	assert.False(t, got[mixed].Sample)
	task, err := r.svc.GetTask(r.adminCtx(), r.tenant, sample)
	require.NoError(t, err)
	assert.Equal(t, 1, task.Counts.Open)
}

// counted counts the statements sent to the database.
type counted struct {
	driver.Connector
	n    *atomic.Int64
	last *placeQuery
}

// placeQuery keeps the places statement, to log its plan.
type placeQuery struct {
	runs atomic.Int64
	text string
	args []any
}

func (c counted) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return countedConn{Conn: conn, n: c.n, last: c.last}, nil
}

type countedConn struct {
	driver.Conn
	n    *atomic.Int64
	last *placeQuery
}

func (c countedConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	if strings.Contains(q, "AS asset_name") {
		c.last.runs.Add(1)
		c.last.text, c.last.args = q, nil
		for _, a := range args {
			c.last.args = append(c.last.args, a.Value)
		}
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

// One list page of 100 tasks over 10,000 findings asks for the places once.
func TestRemediationTaskPlace_OneQueryPerPage(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	r := newRTRig(t)
	// The statistics know the other organizations and not this one, as right
	// after its first large import: the planner expects one finding in it, and a
	// plan that reads all its findings again for each member row does not finish.
	r.exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status)
		SELECT f.tenant_id, f.asset_id, 'sca', 'rt-tool', 'm', 't', 'high', gen_random_uuid()::text, 'new'
		FROM findings f, generate_series(1, 5000) WHERE f.id = $1`, r.otherF.String())
	admin := testdb.OpenAdmin(t)
	_, err := admin.ExecContext(context.Background(), `ANALYZE findings, assets, remediation_task_members, remediation_tasks`)
	require.NoError(t, err)
	ids := make([]shared.ID, 0, 100)
	for range 100 {
		ids = append(ids, r.task("Bulk", r.finding(r.assetA, "new", nil)))
	}
	n := &atomic.Int64{}
	connector, err := pq.NewConnector(dsn)
	require.NoError(t, err)
	last := &placeQuery{}
	db := sql.OpenDB(counted{Connector: connector, n: n, last: last})
	t.Cleanup(func() { _ = db.Close() })
	counting := newPlaceService(db, datascope.Caller{UserID: r.admin.String(), IsAdmin: true})

	count := func(perms []string) int64 {
		saved := r.svc
		r.svc = counting
		defer func() { r.svc = saved }()
		n.Store(0)
		got, _ := r.rows(context.Background(), r.admin, perms...)
		require.Len(t, got, 100)
		return n.Load()
	}
	count(readBoth)
	require.NotEmpty(t, last.text)

	// 9,900 more findings, and the places read in the same transaction: the
	// background ANALYZE cannot have seen them yet. Each member finds its
	// finding and its asset by id, a few pages each.
	tx, err := r.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(context.Background(), `WITH f AS (
		INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status, file_path, start_line)
		SELECT v.id, $1, $2, 'sca', 'rt-tool', 'm', 't', 'high', v.id::text, 'new', 'src/f' || v.n % 7 || '.go', v.n
		FROM (SELECT gen_random_uuid() AS id, n FROM generate_series(1, 9900) n) v
		RETURNING id, start_line)
		INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		SELECT $1, ($3::uuid[])[1 + f.start_line % 100], f.id, 'primary', 'manual' FROM f`,
		r.tenant.String(), r.assetA.String(), pq.Array(rtStrings(ids)))
	require.NoError(t, err)
	_, err = tx.ExecContext(context.Background(), `SET LOCAL statement_timeout = '20s'`)
	require.NoError(t, err)
	plan := planLines(t, tx, last)
	require.NoError(t, tx.Commit())
	// Two reads of a materialized set joined by task cost tasks x findings.
	assert.NotContains(t, plan, "CTE Scan", plan)
	pages := 0
	for _, m := range regexp.MustCompile(`(?:hit|read)=(\d+)`).FindAllStringSubmatch(firstLineWith(plan, "Buffers:"), -1) {
		n, err := strconv.Atoi(m[1])
		require.NoError(t, err)
		pages += n
	}
	t.Logf("pages read without statistics: %d", pages)
	assert.Positive(t, pages, plan)
	assert.Less(t, pages, 200_000, "the organization's findings are read again for each member\n"+plan)

	last.runs.Store(0)
	with, without := count(readBoth), count(readBoth[:1])
	assert.Equal(t, int64(1), last.runs.Load(), "one query for the places of a page")
	// The other statement resolves what the reader may see: once for a page,
	// never once for a task.
	assert.LessOrEqual(t, with-without, int64(2))

	r.exec(`ANALYZE findings`)
	r.exec(`ANALYZE remediation_task_members`)
	t.Log("with statistics\n" + planLines(t, r.db, last))
}

// planLines runs the captured places statement and returns its plan.
func planLines(t *testing.T, db interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, q *placeQuery) string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), "EXPLAIN (ANALYZE, BUFFERS) "+q.text, q.args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var out strings.Builder
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		out.WriteString(line + "\n")
	}
	require.NoError(t, rows.Err())
	return out.String()
}

func firstLineWith(text, part string) string {
	for line := range strings.Lines(text) {
		if strings.Contains(line, part) {
			return line
		}
	}
	return ""
}

func newPlaceService(db *sql.DB, who datascope.Caller) *remediationapp.TaskService {
	pdb := &postgres.DB{DB: db}
	svc := remediationapp.NewTaskService(postgres.NewRemediationTaskRepository(pdb), logger.NewNop())
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(pdb), func(context.Context) datascope.Caller { return who }, logger.NewNop()))
	return svc
}

func rtStrings(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}
