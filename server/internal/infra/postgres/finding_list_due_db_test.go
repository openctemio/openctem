package postgres

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

const dueIndex = "idx_findings_tenant_priority_due"

// Same priority and severity: overdue first, then the nearest date, then no due
// date, newest first (docs/specs/findings-list-clarity.md, R26). A closed finding
// is not due, whatever date it carries.
func TestFindingListDue_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset, foreign := seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, other, nil)
	names := map[string]string{}
	add := func(name string, of, on shared.ID, severity, status string, dueDays, createdDaysAgo any) {
		t.Helper()
		id := shared.NewID().String()
		names[id] = name
		if _, err := db.ExecContext(ctx, `
			INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, priority_class,
				sla_deadline, created_at, resolved_at)
			VALUES ($1, $2, $3, 'sca', 'test', 'msg', $4, $5, $6::text, 'P1', now() + make_interval(days => $7::int),
				now() - make_interval(days => $8::int), CASE WHEN $6::text = 'resolved' THEN now() END)`,
			id, of.String(), on.String(), severity, id, status, dueDays, createdDaysAgo); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	add("no due date, old", tenant, asset, "high", "new", nil, 9)
	add("closed, date long past", tenant, asset, "high", "resolved", -90, 5)
	add("due in 20 days", tenant, asset, "high", "confirmed", 20, 1)
	add("no due date, new", tenant, asset, "high", "new", nil, 2)
	add("due in 3 days", tenant, asset, "high", "in_progress", 3, 30)
	add("10 days overdue", tenant, asset, "high", "fix_applied", -10, 40)
	add("critical, due in 60 days", tenant, asset, "critical", "new", 60, 50)
	add("another organization", other, foreign, "critical", "new", -99, 60)
	want := "critical, due in 60 days|10 days overdue|due in 3 days|due in 20 days|no due date, new|closed, date long past|no due date, old"

	say := func(res pagination.Result[*vulnerability.Finding]) string {
		out := make([]string, 0, len(res.Data))
		for _, f := range res.Data {
			out = append(out, names[f.ID().String()])
		}
		return strings.Join(out, "|")
	}
	repo := NewFindingRepository(&DB{DB: db})
	list, err := repo.List(ctx, vulnerability.NewFindingFilter().WithTenantID(tenant), vulnerability.FindingListOptions{}, pagination.New(1, 50))
	if err != nil {
		t.Fatal(err)
	}
	if got := say(list); got != want {
		t.Errorf("list:\n got %s\nwant %s", got, want)
	}
	w, err := filterspec.Compile(&filterspec.Spec{}, vulnerability.FindingFields, filterspec.SystemActor(tenant, "test"))
	if err != nil {
		t.Fatal(err)
	}
	bySpec, err := repo.ListWhere(ctx, w, pagination.New(1, 50))
	if err != nil {
		t.Fatal(err)
	}
	if got := say(bySpec); got != want {
		t.Errorf("list by filter document:\n got %s\nwant %s", got, want)
	}
}

// The index holds the due date of the statuses that were open when it was
// built. When the open statuses change, the list's order no longer matches it
// and every page sorts all findings of the organization: this fails first.
func TestFindingDueIndexMatchesOpenStatuses_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	var def string
	if err := db.QueryRowContext(context.Background(), `SELECT pg_get_indexdef($1::regclass)`, "public."+dueIndex).Scan(&def); err != nil {
		t.Fatal(err)
	}
	due := def[strings.Index(def, "status"):]
	var got []string
	for _, m := range regexp.MustCompile(`'([a-z_]+)'`).FindAllStringSubmatch(due, -1) {
		got = append(got, m[1])
	}
	want := make([]string, 0, 4)
	for _, s := range vulnerability.OpenStatuses() {
		want = append(want, string(s))
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s was built for the open statuses %v, the code has %v in this order: add a migration that builds a new index and drops this one", dueIndex, got, want)
	}
}

// With one organization among many the page is read from the index, in order, for
// the filters people use.
func TestFindingListUsesDueIndex_DB(t *testing.T) {
	admin := testdb.OpenAdmin(t)
	admin.SetMaxOpenConns(1)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%.120s: %v", q, err)
		}
	}
	var tenant shared.ID
	var made []string
	t.Cleanup(func() {
		for _, id := range made {
			_, _ = admin.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id)
		}
	})
	exec(`SET session_replication_role = replica`)
	for range 20 {
		tenant = shared.NewID()
		made = append(made, tenant.String())
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'due plan', 'due-plan-' || $1::text)`, tenant.String())
		exec(`INSERT INTO assets (tenant_id, name, asset_type) SELECT $1::uuid, 'due-plan-' || i, 'host' FROM generate_series(1, 20) i`, tenant.String())
		exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, priority_class, sla_deadline, created_at, resolved_at, closure_reason, verification)
			SELECT $1::uuid, a.id, 'dast', 'test', 'msg', (ARRAY['critical','high','high','medium','medium','medium','low','info'])[1 + (h & 7)], a.id::text || '-' || i,
				(ARRAY['confirmed','new','in_progress','resolved'])[1 + (h >> 3) % 4], 'P' || (h >> 7) % 4,
				CASE WHEN h % 10 <> 0 THEN now() + make_interval(mins => (h >> 5) % 200000 - 120000) END, now() - make_interval(mins => (h >> 4) % 500000),
				CASE WHEN (h >> 3) % 4 = 3 THEN now() END, CASE WHEN (h >> 3) % 4 = 3 THEN 'unknown' END, CASE WHEN (h >> 3) % 4 = 3 THEN 'unknown' END
			FROM (SELECT id FROM assets WHERE tenant_id = $1::uuid) a, generate_series(1, 100) i, LATERAL (SELECT hashtext(a.id::text || i) & 2147483647 AS h) x`, tenant.String())
	}
	exec(`SET session_replication_role = origin`)
	exec(`ANALYZE findings`)

	for _, tc := range []struct{ name, filter string }{
		{"no filter", ``},
		{"open", `{"field": "state", "op": "eq", "value": "open"}`},
		{"critical and high", `{"field": "severity", "op": "in", "value": ["critical", "high"]}`},
		{"P1", `{"field": "priority_class", "op": "in", "value": ["P1"]}`},
		{"overdue", `{"field": "sla_deadline", "op": "lte", "value": "2100-01-01T00:00:00Z"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &filterspec.Spec{}
			if tc.filter != "" {
				var err error
				if spec, err = filterspec.ParseDocument([]byte(`{"v": 1, "filter": `+tc.filter+`}`), vulnerability.FindingFields, filterspec.Options{}); err != nil {
					t.Fatal(err)
				}
			}
			w, err := filterspec.Compile(spec, vulnerability.FindingFields, filterspec.SystemActor(tenant, "test"))
			if err != nil {
				t.Fatal(err)
			}
			rows, err := admin.QueryContext(ctx, "EXPLAIN SELECT id FROM findings WHERE "+w.SQL+" ORDER BY "+w.OrderBy+" LIMIT 25", w.Args...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rows.Close() }()
			var plan []string
			for rows.Next() {
				var l string
				if err := rows.Scan(&l); err != nil {
					t.Fatal(err)
				}
				plan = append(plan, l)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			p := strings.Join(plan, "\n")
			// Only ties of one creation time are sorted, never the whole set.
			if !strings.Contains(p, "using "+dueIndex) || !strings.Contains(p, "Incremental Sort") {
				t.Errorf("the page does not read %s in order:\n%s", dueIndex, p)
			}
		})
	}
}
