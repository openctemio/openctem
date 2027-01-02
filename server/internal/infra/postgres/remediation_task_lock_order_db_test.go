package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"net/url"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The remediation task writes lock findings that the priority pass and the
// ingest write at the same moment. These tests hold findings whose id order
// and fingerprint order are opposite, so a path that locks by id meets the
// batched writers head on (40P01, a 500 for the person creating the task).

// lockOrderFixture is one organization with three findings: ids ascend,
// fingerprints descend, so ids[2] comes first in the global lock order.
type lockOrderFixture struct {
	tenant, asset shared.ID
	ids           []shared.ID
	seed          *sql.DB
	// path runs the write under test; its sessions carry app as their
	// application_name and look for a deadlock after 3 s, long before the
	// sessions of other (60 s), so Postgres always aborts the path.
	path, other *DB
	app         string
}

func newLockOrderFixture(ctx context.Context, t *testing.T) *lockOrderFixture {
	t.Helper()
	fx := &lockOrderFixture{tenant: shared.NewID(), seed: openSLADB(t)}
	fx.app = "lo-" + fx.tenant.String()
	if _, err := fx.seed.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'lock-order', $2)`,
		fx.tenant.String(), fx.app); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	t.Cleanup(func() { _, _ = fx.seed.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, fx.tenant.String()) })
	fx.asset = seedAsset(ctx, t, fx.seed, fx.tenant)
	for i := range 3 {
		fx.ids = append(fx.ids, fx.finding(ctx, t, fmt.Sprintf("%d-%s", 9-i, fx.tenant)))
	}
	fx.path = lockOrderPool(t, fx.app, "3s")
	fx.other = lockOrderPool(t, fx.app+"-o", "60s")
	return fx
}

// lockOrderPool connects as the administrator: only one may set
// deadlock_timeout.
func lockOrderPool(t *testing.T, app, deadlockTimeout string) *DB {
	t.Helper()
	u, err := url.Parse(testdb.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("application_name", app)
	q.Set("deadlock_timeout", deadlockTimeout)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &DB{DB: db}
}

func (fx *lockOrderFixture) finding(ctx context.Context, t *testing.T, fingerprint string) shared.ID {
	t.Helper()
	id := seedFinding(ctx, t, fx.seed, fx.tenant, fx.asset, "external", "high", "new")
	if _, err := fx.seed.ExecContext(ctx, `UPDATE findings SET fingerprint = $2 WHERE id = $1`, id.String(), fingerprint); err != nil {
		t.Fatalf("set fingerprint: %v", err)
	}
	return id
}

// action stores a fix; auto-join is on, so the auto-join path may use it.
func (fx *lockOrderFixture) action(ctx context.Context, t *testing.T) remediation.Action {
	t.Helper()
	a := remediation.Action{ID: shared.NewID(), TenantID: fx.tenant, Kind: remediation.KindUpgrade, Title: "fix"}
	a.Key = "upgrade:npm:" + a.ID.String() + ":2.0.0"
	if _, err := fx.seed.ExecContext(ctx, `INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin, auto_join, auto_join_at)
		VALUES ($1, $2, $3, $4, $5, 'manual', true, now())`, a.ID.String(), fx.tenant.String(), a.Key, a.Kind, a.Title); err != nil {
		t.Fatalf("seed action: %v", err)
	}
	return a
}

// task stores a task of the action holding members, plus one finding of its
// own when there are none (or extra is set).
func (fx *lockOrderFixture) task(ctx context.Context, t *testing.T, a remediation.Action, extra bool, members ...shared.ID) shared.ID {
	t.Helper()
	if extra {
		members = append(members, seedFinding(ctx, t, fx.seed, fx.tenant, fx.asset, "external", "high", "new"))
	}
	id := shared.NewID()
	if err := NewRemediationTaskRepository(&DB{DB: fx.seed}).CreateTask(ctx, &remediation.NewTaskRecord{
		Task: remediation.Task{ID: id, TenantID: fx.tenant, Title: "seeded"}, Action: a,
		Members: members, Source: remediation.JoinSourceManual,
	}); err != nil {
		t.Fatalf("seed task: %v", err)
	}
	return id
}

func (fx *lockOrderFixture) version(ctx context.Context, t *testing.T, task shared.ID) int {
	t.Helper()
	var v int
	if err := fx.seed.QueryRowContext(ctx, `SELECT version FROM remediation_tasks WHERE id = $1`, task.String()).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// waitBlocked returns once a session of the write under test waits for a lock.
func (fx *lockOrderFixture) waitBlocked(ctx context.Context, t *testing.T, app string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var n int
		if err := fx.other.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE application_name = $1 AND wait_event_type = 'Lock'`, app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
	}
	t.Fatalf("no session of %s waits for a lock", app)
}

// hold locks one finding in a new transaction of the other writer.
func (fx *lockOrderFixture) hold(ctx context.Context, t *testing.T, id shared.ID) *sql.Tx {
	t.Helper()
	tx, err := fx.other.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM findings WHERE id = $1 FOR UPDATE`, id.String()); err != nil {
		t.Fatal(err)
	}
	return tx
}

type lockOrderPath struct {
	name string
	// prepare seeds what the write needs and returns the write.
	prepare func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error
}

// taskLockPaths is every task write that locks several findings.
func taskLockPaths() []lockOrderPath {
	return []lockOrderPath{
		{"create", func(_ context.Context, _ *testing.T, fx *lockOrderFixture) func(context.Context) error {
			id := shared.NewID()
			rec := &remediation.NewTaskRecord{
				Task: remediation.Task{ID: id, TenantID: fx.tenant, Title: "t"},
				Action: remediation.Action{TenantID: fx.tenant, Key: remediation.ManualActionKey(id), Kind: remediation.ActionKindManual,
					Title: "t", Origin: remediation.ActionOriginManual},
				Members: fx.ids[:2], Related: fx.ids[2:], Source: remediation.JoinSourceManual, EventData: map[string]any{"title": "t"},
			}
			return func(ctx context.Context) error {
				err := NewRemediationTaskRepository(fx.path).CreateTask(ctx, rec)
				if err == nil && (rec.Action.ID.IsZero() || len(rec.Members) != 2) {
					return fmt.Errorf("the record does not carry what was stored: %+v", rec)
				}
				return err
			}
		}},
		{"add primary members", addMembersPath(remediation.MemberRolePrimary)},
		{"add related members", addMembersPath(remediation.MemberRoleRelated)},
		{"move", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			a := fx.action(ctx, t)
			from, to := fx.task(ctx, t, a, false, fx.ids...), fx.task(ctx, t, a, true)
			req := remediation.MoveRequest{TenantID: fx.tenant, FromTaskID: from, FromVersion: fx.version(ctx, t, from),
				ToTaskID: &to, ToVersion: fx.version(ctx, t, to), FindingIDs: fx.ids}
			return func(ctx context.Context) error {
				_, err := NewRemediationTaskRepository(fx.path).MoveMembers(ctx, req)
				return err
			}
		}},
		{"split", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			task := fx.task(ctx, t, fx.action(ctx, t), true, fx.ids...)
			req := remediation.SplitRequest{TenantID: fx.tenant, TaskID: task, Version: fx.version(ctx, t, task), FindingIDs: fx.ids, Title: "part"}
			return func(ctx context.Context) error {
				_, _, err := NewRemediationTaskRepository(fx.path).SplitTask(ctx, req)
				return err
			}
		}},
		{"merge", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			a := fx.action(ctx, t)
			target := fx.task(ctx, t, a, true)
			req := remediation.MergeRequest{TenantID: fx.tenant, TargetID: target, TargetVersion: fx.version(ctx, t, target), Sources: map[shared.ID]int{}}
			// One source per finding: the order of the sources is not the
			// order of the locks.
			for _, id := range fx.ids {
				src := fx.task(ctx, t, a, false, id)
				req.Sources[src] = fx.version(ctx, t, src)
			}
			return func(ctx context.Context) error {
				_, err := NewRemediationTaskRepository(fx.path).MergeTasks(ctx, req)
				return err
			}
		}},
		{"accept a suggestion", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			sid, key := shared.NewID(), "upgrade:npm:left-pad:2.0.0"
			if _, err := fx.seed.ExecContext(ctx, `INSERT INTO remediation_suggestions
				(id, tenant_id, kind, algorithm, algorithm_version, action_key, key_kind, title, identity, finding_ids, member_count, confidence)
				VALUES ($1, $2, 'new_group', 'test', 1, $3, 'upgrade', 'fix', 'identity', $4::uuid[], 3, 1)`,
				sid.String(), fx.tenant.String(), key, pq.Array(rtIDStrings(fx.ids))); err != nil {
				t.Fatalf("seed suggestion: %v", err)
			}
			return func(ctx context.Context) error {
				_, err := NewRemediationSuggestionRepository(fx.path).AcceptSuggestion(ctx, remediation.AcceptPlan{
					TenantID: fx.tenant, SuggestionID: sid, Version: 1,
					NewAction: &remediation.Action{TenantID: fx.tenant, Key: key, Kind: remediation.KindUpgrade, Title: "fix"},
					Tasks:     []remediation.AcceptPlanTask{{Title: "fix", FindingIDs: fx.ids}},
				})
				return err
			}
		}},
		{"auto-join", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			a := fx.action(ctx, t)
			task := fx.task(ctx, t, a, true)
			return func(ctx context.Context) error {
				n, err := NewRemediationSuggestionRepository(fx.path).AutoJoin(ctx, fx.tenant, a.ID, task, fx.ids)
				if err == nil && n != 3 {
					return fmt.Errorf("%d findings joined, want 3", n)
				}
				return err
			}
		}},
	}
}

func addMembersPath(role remediation.MemberRole) func(context.Context, *testing.T, *lockOrderFixture) func(context.Context) error {
	return func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
		task := fx.task(ctx, t, fx.action(ctx, t), true)
		req := remediation.AddMembersRequest{TenantID: fx.tenant, TaskID: task, ExpectedVersion: fx.version(ctx, t, task),
			FindingIDs: fx.ids, Role: role, Source: remediation.JoinSourceManual}
		return func(ctx context.Context) error {
			_, _, err := NewRemediationTaskRepository(fx.path).AddMembers(ctx, req)
			return err
		}
	}
}

// markDuplicatePath locks two findings, the first and the last in the order.
func markDuplicatePath() lockOrderPath {
	return lockOrderPath{"mark as a duplicate", func(_ context.Context, _ *testing.T, fx *lockOrderFixture) func(context.Context) error {
		return func(ctx context.Context) error {
			return NewFindingRepository(fx.path).MarkDuplicateOf(ctx, fx.tenant, fx.ids[0], fx.ids[2], "")
		}
	}}
}

// A write that waits for the first finding of the global order holds no other
// finding yet: nobody can be waiting for it in turn.
func TestTaskFindingLocks_FollowTheGlobalOrder_DB(t *testing.T) {
	checkLocksInOrder(t, append(taskLockPaths(), markDuplicatePath()))
}

func checkLocksInOrder(t *testing.T, paths []lockOrderPath) {
	t.Helper()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			ctx := context.Background()
			fx := newLockOrderFixture(ctx, t)
			run := p.prepare(ctx, t, fx)
			first := fx.hold(ctx, t, fx.ids[2])
			done := make(chan error, 1)
			go func() { done <- run(ctx) }()
			fx.waitBlocked(ctx, t, fx.app)

			free, err := queryLockable(ctx, fx.other.DB, fx.ids[:2])
			if err != nil {
				t.Fatal(err)
			}
			if free != 2 {
				t.Errorf("the write already holds %d finding(s) while it waits for the first of the lock order", 2-free)
			}
			if err := first.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("the write failed: %v", err)
			}
		})
	}
}

// queryLockable counts the findings no transaction holds.
func queryLockable(ctx context.Context, db *sql.DB, ids []shared.ID) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT 1 FROM findings WHERE id = ANY($1::uuid[]) FOR UPDATE SKIP LOCKED) free`, pq.Array(rtIDStrings(ids))).Scan(&n)
	return n, err
}

// The priority pass and a task write over the same findings, started at the
// same moment: both finish. A third transaction holds the middle finding until
// both are under way, so each has taken what it locks first.
func TestTaskFindingLocks_NextToThePriorityPass_DB(t *testing.T) {
	checkNextToThePriorityPass(t, append(taskLockPaths(), markDuplicatePath()))
}

func checkNextToThePriorityPass(t *testing.T, paths []lockOrderPath) {
	t.Helper()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			ctx := context.Background()
			fx := newLockOrderFixture(ctx, t)
			run := p.prepare(ctx, t, fx)
			passApp := fx.app + "-p"
			passDB := lockOrderPool(t, passApp, "60s")
			findings := make([]*vulnerability.Finding, 0, len(fx.ids))
			for _, id := range fx.ids {
				f, err := NewFindingRepository(&DB{DB: fx.seed}).GetByID(ctx, fx.tenant, id)
				if err != nil {
					t.Fatal(err)
				}
				findings = append(findings, f)
			}

			middle := fx.hold(ctx, t, fx.ids[1])
			type passResult struct {
				saved int
				err   error
			}
			pass := make(chan passResult, 1)
			go func() {
				n, err := NewScoringRepository(passDB).SavePriorities(ctx, fx.tenant, findings)
				pass <- passResult{n, err}
			}()
			fx.waitBlocked(ctx, t, passApp)
			done := make(chan error, 1)
			go func() { done <- run(ctx) }()
			fx.waitBlocked(ctx, t, fx.app)
			if err := middle.Commit(); err != nil {
				t.Fatal(err)
			}

			if err := <-done; err != nil {
				t.Errorf("the task write failed: %v", err)
			}
			if got := <-pass; got.err != nil || got.saved != 3 {
				t.Errorf("the priority pass saved %d of 3 findings: %v", got.saved, got.err)
			}
		})
	}
}

// A writer outside the lock order (a re-key, a merge) can still deadlock with
// a task write. The write then runs again as a whole and leaves exactly what
// an undisturbed one leaves: no task, member, timeline entry or finding entry
// twice.
func TestTaskFindingLocks_ConflictRunsTheWriteAgainOnce_DB(t *testing.T) {
	checkConflictRunsAgainOnce(t, taskLockPaths())
}

func checkConflictRunsAgainOnce(t *testing.T, paths []lockOrderPath) {
	t.Helper()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			calm := newLockOrderFixture(ctx, t)
			if err := p.prepare(ctx, t, calm)(ctx); err != nil {
				t.Fatalf("undisturbed: %v", err)
			}

			fx := newLockOrderFixture(ctx, t)
			run := p.prepare(ctx, t, fx)
			against := fx.hold(ctx, t, fx.ids[0]) // the last in the order
			done := make(chan error, 1)
			go func() { done <- run(ctx) }()
			fx.waitBlocked(ctx, t, fx.app)
			// The write holds the first finding and waits for the last. This
			// closes the circle; Postgres aborts the write.
			if _, err := against.ExecContext(ctx, `SELECT 1 FROM findings WHERE id = $1 FOR UPDATE`, fx.ids[2].String()); err != nil {
				t.Fatalf("the other writer was aborted instead: %v", err)
			}
			if err := against.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("the write was not run again: %v", err)
			}
			want, got := calm.written(ctx, t), fx.written(ctx, t)
			if !maps.Equal(want, got) {
				t.Errorf("rows after a second run = %v, an undisturbed write leaves %v", got, want)
			}
		})
	}
}

// written counts the rows the writes left in the organization.
func (fx *lockOrderFixture) written(ctx context.Context, t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	for name, q := range map[string]string{
		"actions":            `SELECT count(*) FROM remediation_actions WHERE tenant_id = $1`,
		"tasks":              `SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1`,
		"task versions":      `SELECT COALESCE(sum(version), 0) FROM remediation_tasks WHERE tenant_id = $1`,
		"members":            `SELECT count(*) FROM remediation_task_members WHERE tenant_id = $1`,
		"active members":     `SELECT count(*) FROM remediation_task_members WHERE tenant_id = $1 AND left_at IS NULL`,
		"task events":        `SELECT count(*) FROM remediation_task_events WHERE tenant_id = $1`,
		"finding activities": `SELECT count(*) FROM finding_activities WHERE tenant_id = $1`,
		"duplicates":         `SELECT count(*) FROM findings WHERE tenant_id = $1 AND status = 'duplicate'`,
		"former keys":        `SELECT count(*) FROM finding_fingerprints WHERE tenant_id = $1`,
		"assets":             `SELECT count(*) FROM assets WHERE tenant_id = $1`,
		"asset merges":       `SELECT count(*) FROM asset_merge_log WHERE tenant_id = $1`,
		"location merges":    `SELECT count(*) FROM finding_location_merges WHERE tenant_id = $1`,
		"open merges":        `SELECT count(*) FROM finding_location_merges WHERE tenant_id = $1 AND reverted_at IS NULL`,
		"locations":          `SELECT count(*) FROM finding_locations WHERE tenant_id = $1`,
		"audit entries":      `SELECT count(*) FROM audit_logs WHERE tenant_id = $1`,
	} {
		var n int
		if err := fx.seed.QueryRowContext(ctx, q, fx.tenant.String()).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", name, err)
		}
		out[name] = n
	}
	return out
}
