package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/issuelink"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The reads filter on issuelink.KeyKinds. A kind the table accepts but the
// list lacks would silently stop linking.
func TestLinkKeyKindsMatchTheConstraint(t *testing.T) {
	db := openGroupsDB(t)
	var def string
	if err := db.QueryRowContext(context.Background(), `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conname = 'chk_finding_link_keys_kind' AND conrelid = 'finding_link_keys'::regclass`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	var allowed []string
	for _, m := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(def, -1) {
		allowed = append(allowed, m[1])
	}
	listed := issuelink.KeyKinds()
	slices.Sort(allowed)
	slices.Sort(listed)
	if !slices.Equal(allowed, listed) {
		t.Fatalf("chk_finding_link_keys_kind allows %v, issuelink.KeyKinds lists %v", allowed, listed)
	}
}

// Naming the kinds changes the plan only: for every kind and for each of two
// organizations, loadHolders answers what a read by tenant and key answers.
func TestLoadHoldersAnswersTheSameForEveryKind(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	mine, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)

	var keys []string
	key := func(n int) string { return fmt.Sprintf("%064x", n) }
	for n := range issuelink.KeyKinds() {
		keys = append(keys, key(n+1))
	}
	crowdedKey := key(1000)
	keys = append(keys, crowdedKey)

	// add gives count findings of tenant the same key.
	add := func(tenant, asset shared.ID, kind, k string, count int) {
		if _, err := db.ExecContext(ctx, `
			WITH f AS (
				INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
				SELECT gen_random_uuid(), $1, $2, 'sast', 'link-test', 'm', 'high', gen_random_uuid()::text, 'new'
				FROM generate_series(1, $5::int)
				RETURNING id)
			INSERT INTO finding_link_keys (tenant_id, finding_id, kind, key)
			SELECT $1, f.id, $3, $4 FROM f`, tenant.String(), asset.String(), kind, k, count); err != nil {
			t.Fatal(err)
		}
	}
	for i, tenant := range []shared.ID{mine, other} {
		asset := seedOwnedAsset(ctx, t, db, tenant, nil)
		// The same keys in both organizations, with different holder counts.
		for n, kind := range issuelink.KeyKinds() {
			add(tenant, asset, kind, key(n+1), 2+i)
		}
		add(tenant, asset, issuelink.KindVulnAsset, crowdedKey, issuelink.MaxHolders+1+i)
	}

	for i, tenant := range []shared.ID{mine, other} {
		// The reference reads by tenant and key, with no kind.
		want := stringRows(ctx, t, db, `
			SELECT k.key || '/' || k.kind || '/' || k.finding_id FROM finding_link_keys k
			JOIN findings f ON f.id = k.finding_id AND f.tenant_id = k.tenant_id
			WHERE k.tenant_id = $1 AND k.key = ANY($2) AND k.key <> $3`, tenant.String(), pq.Array(keys), crowdedKey)

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		in := issuelink.Input{Holders: map[string][]issuelink.Holder{}, KeyKinds: map[string]string{}, Created: map[string]time.Time{}}
		crowded, err := loadHolders(ctx, tx, tenant.String(), keys, &in)
		_ = tx.Rollback()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for k, hs := range in.Holders {
			for _, h := range hs {
				got = append(got, k+"/"+in.KeyKinds[k]+"/"+h.FindingID)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if crowded != 1 {
			t.Errorf("organization %d: crowded = %d, want 1", i, crowded)
		}
		if len(want) != len(issuelink.KeyKinds())*(2+i) || !slices.Equal(got, want) {
			t.Errorf("organization %d: %d holders, reference %d", i, len(got), len(want))
		}
	}
}

// Both reads enter the index with the kind, not by tenant alone, and neither
// reads the key table whole for a few keys.
//
// Runs on a private database with filled and analysed tables: on an empty table
// the plans cost the same and the planner's pick (it differs on PostgreSQL 16)
// says nothing about a real one.
func TestLoadHoldersReadsUseKindInTheIndex(t *testing.T) {
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "linkkeyplan", "../../../migrations")
	// Enough keys that reading the table whole costs far more than ten lookups.
	const findings, keysPerFinding = 500, 40

	var tenant shared.ID
	for range 2 {
		tenant = seedTestTenant(ctx, t, db)
		asset := seedOwnedAsset(ctx, t, db, tenant, nil)
		if _, err := db.ExecContext(ctx, `
			WITH f AS (
				INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
				SELECT gen_random_uuid(), $1, $2, 'sast', 'link-test', 'm', 'high', gen_random_uuid()::text, 'new'
				FROM generate_series(1, $4::int)
				RETURNING id)
			INSERT INTO finding_link_keys (tenant_id, finding_id, kind, key)
			SELECT $1, f.id, ($3::text[])[1 + n % cardinality($3::text[])],
			       encode(sha256(convert_to(f.id::text || ':' || n, 'UTF8')), 'hex')
			FROM f CROSS JOIN generate_series(1, $5::int) n`,
			tenant.String(), asset.String(), pq.Array(issuelink.KeyKinds()), findings, keysPerFinding); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"findings", "finding_link_keys"} {
		if _, err := db.ExecContext(ctx, "ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
	keys := stringRows(ctx, t, db, `SELECT key FROM finding_link_keys WHERE tenant_id = $1 ORDER BY key LIMIT 10`, tenant.String())

	for name, q := range map[string]string{"crowded count": countCrowdedLinkKeysSQL, "holders": linkKeyHoldersSQL} {
		plan := strings.Join(stringRows(ctx, t, db, "EXPLAIN "+q, tenant.String(), pq.Array(keys),
			issuelink.MaxHolders, pq.Array(issuelink.KeyKinds())), "\n")
		if !regexp.MustCompile(`Index Cond: .*\bkind\b.{0,8} = ANY`).MatchString(plan) {
			t.Errorf("%s does not enter the index with the kind:\n%s", name, plan)
		}
		if strings.Contains(plan, "Seq Scan on finding_link_keys") {
			t.Errorf("%s reads the key table whole:\n%s", name, plan)
		}
	}
}

// stringRows reads a one-column text result.
func stringRows(ctx context.Context, t *testing.T, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) []string {
	t.Helper()
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
