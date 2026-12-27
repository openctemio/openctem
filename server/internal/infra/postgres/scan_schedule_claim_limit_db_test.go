package postgres

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// claimWorld is a private database with orgs organizations, each with perOrg
// due scans, so that no other test's scans are claimed.
type claimWorld struct {
	db   *sql.DB
	repo *ScanRepository
	// tenants in id order.
	tenants []shared.ID
}

func newClaimWorld(t *testing.T, orgs, perOrg int) *claimWorld {
	t.Helper()
	db := testdb.PrivateDatabase(t, "schedclaim", "../../../migrations")
	w := &claimWorld{db: db, repo: NewScanRepository(&DB{DB: db})}
	due := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
	for range orgs {
		// Random ids: unlike generated ones they are not in the order of
		// insertion, so the order of the claim shows.
		var raw string
		if err := db.QueryRowContext(context.Background(),
			`INSERT INTO tenants (id, name, slug) VALUES (gen_random_uuid(), 'claim', 'claim-' || gen_random_uuid()::text) RETURNING id`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			t.Fatal(err)
		}
		w.tenants = append(w.tenants, id)
		for range perOrg {
			seedDueScan(t, db, id, due)
		}
	}
	slices.SortFunc(w.tenants, func(a, b shared.ID) int {
		switch {
		case a.String() < b.String():
			return -1
		case a.String() > b.String():
			return 1
		}
		return 0
	})
	return w
}

func (w *claimWorld) claim(t *testing.T, after shared.ID, limit int) []scan.ScheduleClaim {
	t.Helper()
	claims, err := w.repo.ClaimDueScans(context.Background(),
		scan.ScheduleClaimRequest{Now: time.Now(), After: after, Limit: limit, Lease: time.Minute})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	return claims
}

func tenantsOf(claims []scan.ScheduleClaim) []string {
	var out []string
	for _, c := range claims {
		out = append(out, c.TenantID.String())
	}
	slices.Sort(out)
	return out
}

// A claim never takes more scans than the limit asked for (the free workers
// of the replica), however many are due, and takes at most one scan of an
// organization at a time.
func TestClaimDueScans_NeverMoreThanTheLimit(t *testing.T) {
	w := newClaimWorld(t, 12, 5) // 60 due scans in 12 organizations

	for _, limit := range []int{3, 8} {
		claims := w.claim(t, shared.ID{}, limit)
		if len(claims) != limit {
			t.Fatalf("limit %d: claimed %d scans, want exactly %d", limit, len(claims), limit)
		}
		if got := tenantsOf(claims); len(slices.Compact(slices.Clone(got))) != limit {
			t.Fatalf("limit %d: organizations %v, want %d different ones", limit, got, limit)
		}
	}
	// The rest is still there for the next claim, and no more than asked.
	if claims := w.claim(t, shared.ID{}, 8); len(claims) != 8 {
		t.Fatalf("second claim: %d scans, want 8", len(claims))
	}

	// One organization with a backlog gives one scan per claim, not its limit.
	one := newClaimWorld(t, 1, 30)
	if claims := one.claim(t, shared.ID{}, 8); len(claims) != 1 {
		t.Fatalf("one organization: claimed %d scans, want 1", len(claims))
	}
}

// Organizations are served one after another in id order, from the one after
// After and around; within an organization the oldest due scan comes first.
func TestClaimDueScans_OrganizationsInOrderOldestFirst(t *testing.T) {
	const orgs = 8
	w := newClaimWorld(t, orgs, 0)
	now := time.Now().UTC().Truncate(time.Microsecond)
	oldest := map[string]shared.ID{}
	for _, org := range w.tenants {
		// Inserted newest first, so insertion order does not give the answer.
		for _, ago := range []time.Duration{time.Hour, 2 * time.Hour, 3 * time.Hour, 4 * time.Hour} {
			id := seedDueScan(t, w.db, org, now.Add(-ago))
			oldest[org.String()] = id
		}
	}

	claims := w.claim(t, shared.ID{}, 3)
	got := tenantsOf(claims)
	want := []string{w.tenants[0].String(), w.tenants[1].String(), w.tenants[2].String()}
	if !slices.Equal(got, want) {
		t.Fatalf("first claim served organizations %v, want the first three in id order %v", got, want)
	}
	for _, c := range claims {
		if c.ScanID != oldest[c.TenantID.String()] {
			t.Fatalf("organization %s: claimed scan %s, want its oldest due scan %s", c.TenantID, c.ScanID, oldest[c.TenantID.String()])
		}
	}

	// The next round starts behind the last organization served.
	next := w.claim(t, w.tenants[2], 3)
	want = []string{w.tenants[3].String(), w.tenants[4].String(), w.tenants[5].String()}
	if got := tenantsOf(next); !slices.Equal(got, want) {
		t.Fatalf("second claim served organizations %v, want %v", got, want)
	}

	// Around: the end of the list, then back to the start.
	around := w.claim(t, w.tenants[5], 4)
	want = []string{w.tenants[0].String(), w.tenants[1].String(), w.tenants[6].String(), w.tenants[7].String()}
	if got := tenantsOf(around); !slices.Equal(got, want) {
		t.Fatalf("round-the-end claim served organizations %v, want %v", got, want)
	}
}
