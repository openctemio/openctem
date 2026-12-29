package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
)

// A claim takes at most its limit, whatever plan PostgreSQL picks.
//
// UPDATE ... WHERE id IN (SELECT ... LIMIT n FOR UPDATE SKIP LOCKED), and the
// same subquery in FROM or USING, may run the subquery again for each row of
// the table. Each run passes over the rows the statement has changed already
// and locks the next n, so one claim could take the whole queue. A queue that
// was empty when its statistics were taken gets that plan by itself. A
// WITH ... AS MATERIALIZED runs once and holds the locks.

const (
	queueTenantID = "a7777777-7777-4777-8777-777777777777"
	claimLimit    = 5
)

type claimCase struct {
	name, table string
	// seed inserts %[1]d rows; %[2]s is their age in minutes, %[3]s a prefix.
	seed    string
	waiting string // the rows a claim may take
	key     string // what claim returns of a row
	oldest  string // the order of the queue
	limit   int
	claim   func(ctx context.Context, db *DB) ([]string, error)
}

func claimCases() []claimCase {
	const t = `'` + queueTenantID + `'`
	queue := func(name, table string, limit int, claim func(ctx context.Context, db *DB) ([]string, error)) claimCase {
		return claimCase{
			name: name, table: table, limit: limit, claim: claim, key: "asset_id", oldest: "enqueued_at", waiting: "enqueued_at <= now()",
			seed: `INSERT INTO ` + table + ` (asset_id, tenant_id, enqueued_at)
				SELECT gen_random_uuid(), ` + t + `, now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
		}
	}
	inTx := func(claim func(ctx context.Context, tx *sql.Tx, limit int) (map[string][]string, []string, error)) func(ctx context.Context, db *DB) ([]string, error) {
		return func(ctx context.Context, db *DB) ([]string, error) {
			var out []string
			err := db.Transaction(ctx, func(tx *sql.Tx) error {
				got, _, err := claim(ctx, tx, claimLimit)
				out = got[queueTenantID]
				return err
			})
			return out, err
		}
	}
	deferHead := func(queue string) func(ctx context.Context, db *DB) ([]string, error) {
		return func(ctx context.Context, db *DB) ([]string, error) {
			_, id, ok, err := deferQueueHead(ctx, db.DB, queue, time.Hour)
			if !ok {
				return nil, err
			}
			return []string{id}, err
		}
	}
	return []claimCase{
		queue("asset risk queue", "asset_risk_queue", claimLimit, func(ctx context.Context, db *DB) ([]string, error) {
			got, err := NewAssetRiskQueueRepository(db).ClaimForPlatform(ctx, claimLimit)
			out := make([]string, 0, len(got))
			for _, g := range got {
				out = append(out, g.AssetID.String())
			}
			return out, err
		}),
		queue("asset domain queue", assetDomainQueue, claimLimit, inTx(claimDomainQueue)),
		queue("asset port queue", assetPortQueue, claimLimit, inTx(claimAssetPortQueue)),
		queue("head of the domain queue", assetDomainQueue, 1, deferHead(assetDomainQueue)),
		queue("head of the port queue", assetPortQueue, 1, deferHead(assetPortQueue)),
		{
			name: "software match queue", table: "vuln_match_queue", limit: claimLimit, key: "tenant_id", oldest: "queued_at", waiting: "true",
			seed: `INSERT INTO vuln_match_queue (tenant_id, queued_at) SELECT gen_random_uuid(), now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewSoftwareMatchRepository(db).DequeueTenants(ctx, claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.String())
				}
				return out, err
			},
		},
		{
			name: "threat alert queue", table: "threat_alert_queue", limit: claimLimit, key: "vuln_id", oldest: "queued_at", waiting: "true",
			seed: `INSERT INTO threat_alert_queue (tenant_id, vuln_id, queued_at)
				SELECT ` + t + `, '%[3]s' || i, now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewThreatAlertRepository(db).Dequeue(ctx, claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.VulnID)
				}
				return out, err
			},
		},
		{
			name: "durable jobs", table: "durable_jobs", limit: claimLimit, key: "id", oldest: "next_attempt_at", waiting: "status = 'pending'",
			seed: `INSERT INTO durable_jobs (tenant_id, kind, subject_id, next_attempt_at)
				SELECT ` + t + `, 'invitation_email', gen_random_uuid(), now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewDurableJobRepository(db).Claim(ctx, []durablejob.Kind{durablejob.KindInvitationEmail}, claimLimit, time.Minute)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.ID.String())
				}
				return out, err
			},
		},
		{
			name: "screenshots of deleted rows", table: "asset_web_evidence_orphans", limit: claimLimit, key: "storage_key", oldest: "queued_at", waiting: "true",
			seed: `INSERT INTO asset_web_evidence_orphans (tenant_id, storage_key, queued_at)
				SELECT ` + t + `, '%[3]s' || i, now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewAssetWebEvidenceRepository(db).TakeOrphans(ctx, claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.Key)
				}
				return out, err
			},
		},
		{
			name: "expired screenshots", table: "asset_web_evidence", limit: claimLimit, key: "screenshot_key", oldest: "screenshot_expires_at", waiting: "screenshot_key IS NOT NULL",
			seed: `INSERT INTO asset_web_evidence (tenant_id, asset_id, url, captured_at, screenshot_key, screenshot_sha256, screenshot_size, screenshot_expires_at)
				SELECT ` + t + `, gen_random_uuid(), 'https://example.com/' || i, now(), '%[3]s' || i, repeat('a', 64), 1, now() - make_interval(mins => %[2]s)
				FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewAssetWebEvidenceRepository(db).ExpireScreenshots(ctx, time.Now(), claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.Key)
				}
				return out, err
			},
		},
		{
			name: "proxy pools nobody answered for", table: "proxy_pools", limit: claimLimit, key: "id", oldest: "created_at", waiting: "reach_notice_at IS NULL",
			seed: `WITH p AS (INSERT INTO proxy_pools (tenant_id, name, created_at)
					SELECT ` + t + `, '%[3]s' || i, now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i RETURNING id, tenant_id)
				INSERT INTO proxy_sensor_assignments (sensor_id, tenant_id, mode, pool_id) SELECT gen_random_uuid(), tenant_id, 'pool', id FROM p`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewProxyPoolRepository(db).ClaimUnansweredPools(ctx, claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.ID.String())
				}
				return out, err
			},
		},
		{
			name: "requests nobody was told about", table: "finding_status_approvals", limit: claimLimit, key: "finding_id", oldest: "created_at", waiting: "approvers_notified_at IS NULL",
			seed: `INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, status, requested_by_actor, created_at)
				SELECT ` + t + `, gen_random_uuid(), 'accepted', 'pending', 'vex', now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewFindingApprovalRepository(db).ClaimUnnotifiedVEXRequests(ctx, claimLimit)
				var out []string
				for _, ids := range got {
					for _, id := range ids {
						out = append(out, id.String())
					}
				}
				return out, err
			},
		},
		{
			name: "pipeline results to post", table: "ci_runs", limit: claimLimit, key: "id", oldest: "decoration_updated_at", waiting: "decoration_state = 'pending'",
			seed: `INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, decoration_state, evaluated_at, decoration_updated_at)
				SELECT gen_random_uuid(), ` + t + `, gen_random_uuid(), 'github', 'example.com', 'r', 'pending', now(), now() - make_interval(mins => %[2]s)
				FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewCIRunRepository(db).ClaimDecorations(ctx, claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.ID.String())
				}
				return out, err
			},
		},
		{
			name: "deleted assets", table: "assets", limit: claimLimit, oldest: "deleted_at", waiting: "deleted_at IS NOT NULL",
			seed: `INSERT INTO assets (tenant_id, name, asset_type, deleted_at)
				SELECT ` + t + `, '%[3]s' || i || '.example.com', 'host', now() - make_interval(days => 90, mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				n, err := NewAssetRepository(db).PurgeDeleted(ctx, time.Now().Add(-24*time.Hour), claimLimit)
				return make([]string, n), err // it says how many, not which
			},
		},
		{ // last: it empties the table of organizations
			name: "organizations due for deletion", table: "tenants", limit: claimLimit, key: "id", oldest: "deletion_due_at", waiting: "status = 'pending_deletion'",
			seed: `INSERT INTO tenants (name, slug, status, deletion_due_at)
				SELECT 'claim', '%[3]s' || i, 'pending_deletion', now() - make_interval(mins => %[2]s) FROM generate_series(1, %[1]d) i`,
			claim: func(ctx context.Context, db *DB) ([]string, error) {
				got, err := NewOrganizationStatusRepository(db).ClaimDue(ctx, time.Now(), time.Now().Add(-time.Hour), claimLimit)
				out := make([]string, 0, len(got))
				for _, g := range got {
					out = append(out, g.String())
				}
				return out, err
			},
		},
	}
}

// claimDB is a private database without automatic statistics; planner sets
// which plans its connections may use.
type claimDB struct {
	*sql.DB
	name string
}

func newClaimDB(t *testing.T) *claimDB {
	t.Helper()
	db := &claimDB{DB: testdb.PrivateDatabase(t, "claimlimit", "../../../migrations")}
	// Every statement gets a new connection, so it has the settings of now.
	db.SetMaxIdleConns(0)
	if err := db.QueryRowContext(context.Background(), `SELECT current_database()`).Scan(&db.name); err != nil {
		t.Fatal(err)
	}
	db.exec(t, `INSERT INTO tenants (id, name, slug) VALUES ('`+queueTenantID+`', 'claims', 'claims')`)
	return db
}

func (db *claimDB) exec(t *testing.T, q string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q); err != nil {
		t.Fatalf("%.160s: %v", q, err)
	}
}

func (db *claimDB) planner(t *testing.T, off ...string) {
	t.Helper()
	db.exec(t, `ALTER DATABASE `+db.name+` RESET ALL`)
	for _, s := range off {
		db.exec(t, `ALTER DATABASE `+db.name+` SET `+s+` = off`)
	}
}

// fill puts n waiting rows in the table, with statistics taken when all its
// rows were deleted.
func (db *claimDB) fill(t *testing.T, c claimCase, n int, oldestFirst bool) {
	t.Helper()
	age := "i"
	if oldestFirst {
		age = "10000 - i"
	}
	// No foreign keys and triggers while filling: only the queue matters.
	const bare = `SET session_replication_role = replica; `
	db.exec(t, `ALTER TABLE `+c.table+` SET (autovacuum_enabled = false)`)
	db.exec(t, bare+`DELETE FROM `+c.table)
	db.exec(t, bare+fmt.Sprintf(c.seed, n, age, "old-"))
	db.exec(t, bare+`DELETE FROM `+c.table)
	db.exec(t, `ANALYZE `+c.table)
	db.exec(t, bare+fmt.Sprintf(c.seed, n, age, "new-"))
}

func (db *claimDB) waiting(t *testing.T, c claimCase) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM `+c.table+` WHERE `+c.waiting).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// holdOldest locks the 5 rows at the head of the queue until tx ends.
func holdOldest(ctx context.Context, t *testing.T, tx *sql.Tx, c claimCase) map[string]bool {
	t.Helper()
	rows, err := tx.QueryContext(ctx, `SELECT `+c.key+`::text FROM `+c.table+` WHERE `+c.waiting+` ORDER BY `+c.oldest+` LIMIT 5 FOR UPDATE`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	held := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		held[k] = true
	}
	if err := rows.Err(); err != nil || len(held) != 5 {
		t.Fatalf("held %d rows, %v", len(held), err)
	}
	return held
}

func TestClaimsKeepTheirLimit_DB(t *testing.T) {
	db := newClaimDB(t)
	plans := []struct {
		name string
		off  []string
	}{
		{"planner alone", nil},
		{"nested loops", []string{"enable_hashjoin", "enable_mergejoin", "enable_material"}},
		{"nested loops, no hash", []string{"enable_hashjoin", "enable_mergejoin", "enable_material", "enable_hashagg", "enable_sort"}},
	}
	const rows = 100
	for _, c := range claimCases() {
		t.Run(c.name, func(t *testing.T) {
			for _, p := range plans {
				for _, oldestFirst := range []bool{true, false} {
					db.planner(t)
					db.fill(t, c, rows, oldestFirst)
					db.planner(t, p.off...)
					got, err := c.claim(context.Background(), &DB{DB: db.DB})
					if err != nil {
						t.Fatal(err)
					}
					if gone := rows - db.waiting(t, c); len(got) != c.limit || gone != c.limit {
						t.Errorf("%s, oldest first %v: the claim took %d rows and returned %d, want %d", p.name, oldestFirst, gone, len(got), c.limit)
					}
				}
			}
		})
	}
}

// Rows another worker holds are passed over, not waited for, and two workers
// that empty a queue side by side never take a row twice.
func TestClaimsOfTwoWorkers_DB(t *testing.T) {
	db := newClaimDB(t)
	const rows = 60
	for _, c := range claimCases() {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			db.planner(t)
			db.fill(t, c, rows, true)
			db.planner(t, "enable_hashjoin", "enable_mergejoin", "enable_material")

			if c.key != "" {
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback() }()
				held := holdOldest(ctx, t, tx, c)
				short, stop := context.WithTimeout(ctx, 10*time.Second)
				defer stop()
				got, err := c.claim(short, &DB{DB: db.DB})
				if err != nil || len(got) != c.limit {
					t.Fatalf("beside a worker that holds 5 rows: %d rows, %v; want %d", len(got), err, c.limit)
				}
				for _, k := range got {
					if held[k] {
						t.Errorf("took %s, which the other worker holds", k)
					}
				}
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
			}

			left := db.waiting(t, c)
			var (
				mu    sync.Mutex
				wg    sync.WaitGroup
				total int
				seen  = map[string]bool{}
			)
			for range 2 {
				wg.Go(func() {
					for {
						got, err := c.claim(ctx, &DB{DB: db.DB})
						if err != nil {
							t.Errorf("claim: %v", err)
							return
						}
						if len(got) == 0 {
							return
						}
						mu.Lock()
						if len(got) > c.limit {
							t.Errorf("one claim took %d rows, want at most %d", len(got), c.limit)
						}
						total += len(got)
						for _, k := range got {
							if c.key != "" && seen[k] {
								t.Errorf("%s was taken twice", k)
							}
							seen[k] = true
						}
						mu.Unlock()
					}
				})
			}
			wg.Wait()
			if still := db.waiting(t, c); total != left || still != 0 {
				t.Errorf("the two workers took %d of %d rows, %d still wait", total, left, still)
			}
		})
	}
}

// A subquery that locks and limits stands in a WITH or gives one value
// (id = (SELECT ...)): both run once. LATERAL runs it per row on purpose.
func TestNoClaimInAJoinedSubquery(t *testing.T) {
	open := regexp.MustCompile(`\((?:\s|--[^\n]*\n)*SELECT\b`)
	lock := regexp.MustCompile(`\bFOR\s+(NO\s+KEY\s+)?UPDATE\b`)
	once := regexp.MustCompile(`(\bAS(\s+MATERIALIZED)?|=|\bLATERAL)\s*$`)
	found := 0
	err := filepath.WalkDir("../..", func(path string, _ os.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(raw)
		for _, m := range open.FindAllStringIndex(src, -1) {
			depth, end := 0, m[0]
			for ; end < len(src); end++ {
				if src[end] == '(' {
					depth++
				} else if src[end] == ')' {
					if depth--; depth == 0 {
						break
					}
				}
			}
			body := src[m[0]:end]
			if !lock.MatchString(body) || !strings.Contains(body, "LIMIT") {
				continue
			}
			found++
			if before := src[max(0, m[0]-40):m[0]]; !once.MatchString(before) {
				t.Errorf("%s:%d: a joined subquery with LIMIT and FOR UPDATE may run once per row and take more than its limit; put it in WITH ... AS MATERIALIZED",
					path, 1+strings.Count(src[:m[0]], "\n"))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found < 20 {
		t.Errorf("found only %d claims: the test no longer reads them", found)
	}
}
