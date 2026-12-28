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

// A page of the findings list finds its ids once, also while the table
// statistics are older than the data, as after a large import. Read from the
// plan, so a slow machine cannot fail it. The pages are the slices of the whole
// ordered list, for findings that only their id tells apart and for filters
// that read other tables.
//
// Runs on a private database: statistics taken when every row was deleted, then
// 1,000 findings, with no automatic statistics.
func TestFindingList_OldStatistics_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "findingpage", "../../../migrations")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%.120s: %v", q, err)
		}
	}
	const (
		tenant = "a5555555-5555-4555-8555-555555555555"
		hostA  = "b5555555-5555-4555-8555-555555555555"
		hostB  = "b6666666-6666-4666-8666-666666666666"
		person = "c5555555-5555-4555-8555-555555555555"
	)
	seed := func(prefix string, n int) {
		t.Helper()
		exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, priority_class, assigned_to)
			SELECT $1::uuid, CASE WHEN i % 4 = 0 THEN $3::uuid ELSE $2::uuid END, 'dast', 'nuclei', $4::text || i,
				(ARRAY['high', 'medium'])[1 + i % 2], $4::text || i, 'new', 'P1', CASE WHEN i % 5 = 0 THEN $5::uuid END
			FROM generate_series(1, $6::int) i`, tenant, hostA, hostB, prefix, person, n)
	}
	exec(`ALTER TABLE findings SET (autovacuum_enabled = false)`)
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'p', 'finding-page')`, tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $3, 'a.example.com', 'host'), ($2, $3, 'b.example.com', 'host')`, hostA, hostB, tenant)
	exec(`INSERT INTO users (id, email, name) VALUES ($1, 'finding-page@example.com', 'reader')`, person)
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, person, tenant, hostB)
	seed("old-", 1000)
	exec(`DELETE FROM findings`)
	exec(`ANALYZE findings`)
	seed("new-", 1000)

	type node struct {
		Type  string  `json:"Node Type"`
		Loops float64 `json:"Actual Loops"`
		Plans []node  `json:"Plans"`
	}
	repo := NewFindingRepository(&DB{DB: db})
	for _, tc := range []struct {
		name   string
		values url.Values
		scoped bool
		want   int
	}{
		{"no filter", nil, false, 1000},
		{"tool", url.Values{"tool_name": {"nuclei"}}, false, 1000},
		{"asset name", url.Values{"asset_name": {"b.example.com"}}, false, 250},
		{"search", url.Values{"q": {"b.example"}}, false, 250},
		{"assigned to me", url.Values{"related_to": {"me"}}, false, 200},
		// 250 on the asset they see and 200 assigned to them, 50 of them both.
		{"one member", nil, true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := filterspec.ParseValues(tc.values, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict})
			if err != nil {
				t.Fatal(err)
			}
			in := filterspec.UserActorInput{TenantID: mustID(t, tenant), UserID: mustID(t, person), IsAdmin: !tc.scoped}
			if tc.scoped {
				in.Scope = &shared.DataScope{TenantID: in.TenantID, UserID: in.UserID}
			}
			actor, err := filterspec.UserActor(in)
			if err != nil {
				t.Fatal(err)
			}
			w, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
			if err != nil {
				t.Fatal(err)
			}

			var raw []byte
			if err := db.QueryRowContext(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+buildFindingPageQuery(repo.selectQuery(), w.SQL, w.OrderBy, 20, 0), w.Args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plan []struct {
				Plan node `json:"Plan"`
			}
			if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
				t.Fatalf("plan: %v", err)
			}
			// How often the sort below the LIMIT ran: its result is the page.
			limits, most := 0, 0.0
			var walk func(n node)
			walk = func(n node) {
				if n.Type == "Limit" {
					limits++
					for _, c := range n.Plans {
						most = max(most, c.Loops)
					}
					return
				}
				for _, c := range n.Plans {
					walk(c)
				}
			}
			walk(plan[0].Plan)
			if limits != 1 || most != 1 {
				t.Errorf("the ids of the page are found %.0f times (%d limits), want once", most, limits)
			}

			var whole []string
			messages := map[string]string{}
			rows, err := db.QueryContext(ctx, `SELECT id, message FROM findings WHERE `+w.SQL+` ORDER BY `+w.OrderBy, w.Args...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id, message string
				if err := rows.Scan(&id, &message); err != nil {
					t.Fatal(err)
				}
				whole, messages[id] = append(whole, id), message
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if len(whole) != tc.want {
				t.Fatalf("%d findings match, want %d", len(whole), tc.want)
			}
			for _, p := range []int{1, 2, tc.want / 20, tc.want/20 + 1} {
				res, err := repo.ListWhere(ctx, w, pagination.New(p, 20))
				if err != nil {
					t.Fatalf("page %d: %v", p, err)
				}
				from := min((p-1)*20, len(whole))
				if got, want := listIDs(res), whole[from:min(from+20, len(whole))]; !slices.Equal(got, want) || res.Total != int64(tc.want) {
					t.Errorf("page %d of %d findings:\n got %v\nwant %v", p, res.Total, got, want)
				}
				for _, f := range res.Data {
					if want := messages[f.ID().String()]; f.Message() != want {
						t.Errorf("page %d: finding %s has the message %q, want %q", p, f.ID(), f.Message(), want)
					}
				}
			}
		})
	}
}
