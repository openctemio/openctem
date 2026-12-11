package postgres

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
)

// An open alert of a CVE whose record the source rejected closes with the
// reason rejected_upstream and stays in the table (the history is kept); an
// alert of a live CVE is not touched, and a second pass finds nothing to do.
// Requires DATABASE_URL.
func TestThreatAlertRepository_ResolveRejected_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewThreatAlertRepository(&DB{DB: sqlDB})
	tenant := seedTestTenant(ctx, t, sqlDB)
	n := rand.IntN(100000) //nolint:gosec // a test id, not a secret
	rejected, live := fmt.Sprintf("CVE-2094-%05d", n), fmt.Sprintf("CVE-2093-%05d", n)
	t.Cleanup(func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM threat_alerts WHERE tenant_id = $1`, tenant.String())
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM cve_records WHERE cve_id IN ($1, $2)`, rejected, live)
	})
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO cve_records (cve_id, status, description) VALUES ($1, 'Rejected', 'x'), ($2, 'published', 'y')`, rejected, live); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{rejected, live} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO threat_alerts (tenant_id, vuln_id, level, tier, state, ets) VALUES ($1, $2, 'digest', 'confirmed', 'new', 50)`,
			tenant.String(), v); err != nil {
			t.Fatal(err)
		}
	}

	got, err := repo.ResolveRejected(ctx, threatalert.ReasonRejectedUpstream, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got < 1 {
		t.Fatalf("resolved %d, want at least the rejected CVE's alert", got)
	}
	state := func(vuln string) (s, reason string) {
		if err := sqlDB.QueryRowContext(ctx, `SELECT state, state_reason FROM threat_alerts WHERE tenant_id = $1 AND vuln_id = $2`, tenant.String(), vuln).Scan(&s, &reason); err != nil {
			t.Fatalf("alert of %s is gone (history lost): %v", vuln, err)
		}
		return s, reason
	}
	if s, r := state(rejected); s != "resolved" || r != threatalert.ReasonRejectedUpstream {
		t.Fatalf("rejected CVE's alert: %s / %s", s, r)
	}
	if s, _ := state(live); s != "new" {
		t.Fatalf("a live CVE's alert was closed: %s", s)
	}
	if again, _ := repo.ResolveRejected(ctx, threatalert.ReasonRejectedUpstream, time.Now()); again != 0 {
		t.Fatalf("second pass resolved %d", again)
	}
}
