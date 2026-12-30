package postgres

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A member who sees many findings gets a page without the database reading all
// of them, and the page holds the same findings in the same order as the whole
// list cut into pages: for a member of every asset, of assets whose findings
// all sort last, of few assets, of none, and with assigned findings only. The
// console's "most urgent first" sort gets the same; "least urgent first" has no
// index to take the first findings from and is read as before.
func TestFindingList_ScopedWindow_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "findingwindow", "../../../migrations")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%.120s: %v", q, err)
		}
	}
	const tenant, other = "a7777777-7777-4777-8777-777777777777", "a8888888-8888-4888-8888-888888888888"
	members := map[string]string{
		"every asset":   "c1111111-1111-4111-8111-111111111111",
		"last in order": "c2222222-2222-4222-8222-222222222222",
		"few assets":    "c3333333-3333-4333-8333-333333333333",
		"no asset":      "c4444444-4444-4444-8444-444444444444",
		"assigned only": "c5555555-5555-4555-8555-555555555555",
		"no limit":      "c6666666-6666-4666-8666-666666666666",
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'w', 'finding-window'), ($2, 'o', 'finding-window-other')`, tenant, other)
	for name, id := range members {
		exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', $2)`, id, name)
	}
	// 40 assets with 400 findings each. Those of the first ten are P0, so the
	// first 4,000 findings of the list are on them.
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type)
		SELECT ('b0000000-0000-4000-8000-' || lpad(i::text, 12, '0'))::uuid, $1::uuid, 'h' || i || '.example.com', 'host' FROM generate_series(1, 40) i`, tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ('b0000000-0000-4000-8000-000000000099', $1, 'other.example.com', 'host')`, other)
	seed := func(tenant, prefix string, from, to, each int) {
		exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, priority_class)
			SELECT $1::uuid, ('b0000000-0000-4000-8000-' || lpad(a::text, 12, '0'))::uuid, 'dast', 'nuclei', $2::text || a || '-' || i,
				(ARRAY['high', 'medium', 'critical'])[1 + i % 3], $2::text || a || '-' || i, 'new', CASE WHEN a <= 10 THEN 'P0' ELSE 'P2' END
			FROM generate_series($3::int, $4::int) a, generate_series(1, $5::int) i`, tenant, prefix, from, to, each)
	}
	seed(tenant, "f-", 1, 40, 400)
	seed(other, "o-", 99, 99, 50)
	scope := func(member string, from, to int) {
		exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id)
			SELECT $1::uuid, $2::uuid, ('b0000000-0000-4000-8000-' || lpad(a::text, 12, '0'))::uuid FROM generate_series($3::int, $4::int) a`, members[member], tenant, from, to)
	}
	scope("every asset", 1, 40)
	scope("last in order", 11, 40)
	scope("few assets", 12, 13)
	exec(`UPDATE findings SET assigned_to = $1 WHERE tenant_id = $2 AND message IN ('f-1-7', 'f-20-7', 'f-40-7')`, members["assigned only"], tenant)
	exec(`ANALYZE`)

	repo := NewFindingRepository(&DB{DB: db})
	for _, tc := range []struct {
		member string
		want   int
		more   bool
		window string // what the first step gives: a full page, nothing, or it is left out
	}{
		{"every asset", 16000, true, "full"},
		{"last in order", 12000, true, "empty"},
		{"few assets", 800, false, "none"},
		{"no asset", 0, false, "none"},
		{"assigned only", 3, false, "none"},
		// Every asset but hidden ones: the list's index serves that already.
		{"no limit", 16000, true, "none"},
	} {
		for _, sort := range []string{"", "priority_class,-created_at", "-priority_class,-created_at"} {
			t.Run(tc.member+" "+sort, func(t *testing.T) {
				window := tc.window
				if sort == "-priority_class,-created_at" {
					window = "none"
				}
				values := url.Values{}
				if sort != "" {
					values.Set("sort", sort)
				}
				spec, err := filterspec.ParseValues(values, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict})
				if err != nil {
					t.Fatal(err)
				}
				in := filterspec.UserActorInput{TenantID: mustID(t, tenant), UserID: mustID(t, members[tc.member])}
				in.Scope = &shared.DataScope{TenantID: in.TenantID, UserID: in.UserID, Unrestricted: tc.member == "no limit"}
				actor, err := filterspec.UserActor(in)
				if err != nil {
					t.Fatal(err)
				}
				w, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
				if err != nil {
					t.Fatal(err)
				}

				var whole []string
				rows, err := db.QueryContext(ctx, `SELECT id FROM findings WHERE `+w.SQL+` ORDER BY `+w.OrderBy, w.Args...)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					var id string
					if err := rows.Scan(&id); err != nil {
						t.Fatal(err)
					}
					whole = append(whole, id)
				}
				if err := rows.Err(); err != nil || len(whole) != tc.want {
					t.Fatalf("%d findings match, want %d (%v)", len(whole), tc.want, err)
				}
				// The first, the last within and the first beyond the window, and the end of the list.
				for _, p := range []int{1, 2, findingWindowRows / 25, findingWindowRows/25 + 1, tc.want/25 + 1} {
					res, more, err := repo.ListWhereCapped(ctx, w, pagination.New(p, 25))
					if err != nil {
						t.Fatalf("page %d: %v", p, err)
					}
					from := min((p-1)*25, len(whole))
					if got, want := listIDs(res), whole[from:min(from+25, len(whole))]; !slices.Equal(got, want) || more != tc.more {
						t.Errorf("page %d (more %t):\n got %v\nwant %v", p, more, got, want)
					}
				}

				first := findingWindowWhere(w, pagination.New(1, 25), tc.more)
				if window == "none" {
					if first != "" {
						t.Error("the window is read for nothing")
					}
					return
				}
				if first == "" {
					t.Fatal("the page sorts every finding the member sees")
				}
				returned, read := rowsOfFindings(t, repo, first, w)
				// A chosen order may be read another way in a database this small.
				if sort == "" && read > 3*findingWindowRows {
					t.Errorf("the first step reads %.0f findings, want at most %d", read, 3*findingWindowRows)
				}
				if want := map[string]float64{"full": 25, "empty": 0}[window]; returned != want {
					t.Errorf("the first step gives %.0f findings, want %.0f", returned, want)
				}
			})
		}
	}
}

// rowsOfFindings runs one page of where and returns the rows it gave and the
// rows it read from findings.
func rowsOfFindings(t *testing.T, repo *FindingRepository, where string, w *filterspec.Where) (returned, read float64) {
	t.Helper()
	var raw []byte
	if err := repo.db.QueryRowContext(context.Background(), `EXPLAIN (ANALYZE, FORMAT JSON) SELECT id FROM findings WHERE `+where+` ORDER BY `+w.OrderBy+` LIMIT 25`, w.Args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	type node struct {
		Relation string  `json:"Relation Name"`
		Rows     float64 `json:"Actual Rows"`
		Removed  float64 `json:"Rows Removed by Filter"`
		Loops    float64 `json:"Actual Loops"`
		Plans    []node  `json:"Plans"`
	}
	var plan []struct {
		Plan node `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
		t.Fatalf("plan: %v", err)
	}
	var walk func(n node)
	walk = func(n node) {
		if n.Relation == "findings" {
			read += (n.Rows + n.Removed) * n.Loops
		}
		for _, c := range n.Plans {
			walk(c)
		}
	}
	walk(plan[0].Plan)
	return plan[0].Plan.Rows, read
}
