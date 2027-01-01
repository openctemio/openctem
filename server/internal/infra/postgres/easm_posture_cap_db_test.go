package postgres_test

import (
	"context"
	"fmt"
	"testing"

	postureapp "github.com/openctemio/openctem/server/internal/app/posture"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/posture"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A critical exposure caps the grade while it is open (active or in
// progress), not once it is accepted or resolved. 50 assets and one takeover
// score 92 without the cap.
func TestAcceptedExposureDoesNotCap(t *testing.T) {
	db := testdb.PrivateDatabase(t, "posture_cap", "../../../migrations")
	repo := postgres.NewEASMPostureRepository(&postgres.DB{DB: db})
	svc := postureapp.NewService(repo, nil, nil)
	ctx := context.Background()
	tid := shared.NewID()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tid.String(), "t-"+tid.String())
	var asset string
	for i := range 50 {
		id := shared.NewID()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'subdomain', 'public', 'medium')`,
			id.String(), tid.String(), fmt.Sprintf("h%d.example.com", i))
		asset = id.String()
	}
	exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
		VALUES ($1, $2, 'subdomain_takeover', 'takeover', 'cap-1', 'posture-test', 'critical', 'active')`, tid.String(), asset)

	rebuild := func() (posture.Sums, *postureapp.View) {
		t.Helper()
		sums, err := repo.Rebuild(ctx, tid)
		if err != nil {
			t.Fatal(err)
		}
		v, err := svc.ReadForScope(ctx, tid, nil)
		if err != nil {
			t.Fatal(err)
		}
		return sums, v
	}
	for _, state := range []string{"active", "in_progress"} {
		exec(`UPDATE exposure_events SET state = $2 WHERE tenant_id = $1`, tid.String(), state)
		sums, v := rebuild()
		for _, sc := range []posture.Score{posture.Compute(sums), v.Score} {
			if sc.Value != 79 || sc.Grade != "C" || sc.CapCount != 1 {
				t.Errorf("%s: got %d %s, cap %d, want 79 C, 1", state, sc.Value, sc.Grade, sc.CapCount)
			}
		}
		if len(v.Plan.Steps) != 1 || v.Plan.Steps[0].Item.AssetID != asset {
			t.Errorf("%s: plan = %+v", state, v.Plan)
		}
		if len(v.Roots) != 1 || v.Roots[0].Score.Grade != "C" {
			t.Errorf("%s: roots = %+v", state, v.Roots)
		}
	}
	// Closing lifts the cap at once; the points wait for the next refresh.
	exec(`UPDATE exposure_events SET state = 'accepted' WHERE tenant_id = $1`, tid.String())
	v, err := svc.ReadForScope(ctx, tid, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Score.CapCount != 0 || v.Score.Value != 92 || v.Score.Grade != "A" {
		t.Errorf("accepted, before refresh: %d %s, cap %d", v.Score.Value, v.Score.Grade, v.Score.CapCount)
	}
	if _, v = rebuild(); v.Score.CapCount != 0 || v.Score.Value != 100 {
		t.Errorf("accepted: %d %s, cap %d", v.Score.Value, v.Score.Grade, v.Score.CapCount)
	}
}
