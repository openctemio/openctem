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

// A high exposure holds the grade at B while it is open, a critical one at C
// whatever the high ones say, and a lower score stays. 50 assets and one high
// takeover score 95 without the cap.
func TestOpenHighExposureCapsAtB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "posture_cap_high", "../../../migrations")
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
	var assets []string
	for i := range 50 {
		id := shared.NewID()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'subdomain', 'public', 'medium')`,
			id.String(), tid.String(), fmt.Sprintf("h%d.example.com", i))
		assets = append(assets, id.String())
	}
	add := func(asset, severity, fp string) {
		exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
			VALUES ($1, $2, 'subdomain_takeover', 'takeover', $3, 'posture-test', $4, 'active')`, tid.String(), asset, fp, severity)
	}
	add(assets[0], "high", "high-1")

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
	check := func(step string, sc posture.Score, value int, grade, reason string, n int64) {
		t.Helper()
		if sc.Value != value || sc.Grade != grade || sc.CapReason != reason || sc.CapCount != n {
			t.Errorf("%s: got %d %s, cap %q x%d, want %d %s, %q x%d",
				step, sc.Value, sc.Grade, sc.CapReason, sc.CapCount, value, grade, reason, n)
		}
	}
	for _, state := range []string{"active", "in_progress"} {
		exec(`UPDATE exposure_events SET state = $2 WHERE tenant_id = $1`, tid.String(), state)
		sums, v := rebuild()
		check(state+" stored", posture.Compute(sums), 89, "B", "open_high_exposures", 1)
		check(state+" read", v.Score, 89, "B", "open_high_exposures", 1)
		if len(v.Plan.Steps) != 1 || v.Plan.Steps[0].Item.AssetID != assets[0] {
			t.Errorf("%s: plan = %+v", state, v.Plan)
		}
		if len(v.Roots) != 1 || v.Roots[0].Score.Grade != "B" || v.Roots[0].Score.CapReason != "open_high_exposures" {
			t.Errorf("%s: roots = %+v", state, v.Roots)
		}
	}

	add(assets[1], "critical", "critical-1")
	sums, v := rebuild()
	check("high and critical stored", posture.Compute(sums), 79, "C", "open_critical_exposures", 1)
	check("high and critical read", v.Score, 79, "C", "open_critical_exposures", 1)
	// From C the plan removes the critical one and stops at B.
	if v.Plan.Target != "B" || len(v.Plan.Steps) != 1 || v.Plan.Steps[0].Item.AssetID != assets[1] {
		t.Errorf("plan = %+v", v.Plan)
	}

	// Many high exposures score below the cap: the score stays.
	for i := 2; i < 40; i++ {
		add(assets[i], "high", fmt.Sprintf("more-%d", i))
	}
	exec(`UPDATE exposure_events SET state = 'resolved' WHERE tenant_id = $1 AND severity = 'critical'`, tid.String())
	_, v = rebuild()
	if v.Score.Value >= 89 || v.Score.Value != int(v.Score.Raw) {
		t.Errorf("low score: %d %s raw %v, cap %q", v.Score.Value, v.Score.Grade, v.Score.Raw, v.Score.CapReason)
	}

	// Closing the last high one lifts the cap at once.
	exec(`UPDATE exposure_events SET state = 'resolved' WHERE tenant_id = $1 AND fingerprint <> 'high-1'`, tid.String())
	_, v = rebuild()
	check("one high left", v.Score, 89, "B", "open_high_exposures", 1)
	exec(`UPDATE exposure_events SET state = 'accepted' WHERE tenant_id = $1`, tid.String())
	v, err := svc.ReadForScope(ctx, tid, nil)
	if err != nil {
		t.Fatal(err)
	}
	check("closed", v.Score, 95, "A", "", 0)
}

// An asset below the plan candidates with a critical and a high exposure in one
// category keeps its whole points: the score after its step is the score with
// both closed.
func TestCappingItemBelowPlanCandidates(t *testing.T) {
	db := testdb.PrivateDatabase(t, "posture_cap_items", "../../../migrations")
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
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality)
		SELECT gen_random_uuid(), $1::uuid, 'h' || g || '.example.com', 'subdomain', 'public', 'high'
		FROM generate_series(1, 2000) g`, tid.String())
	// 210 assets with more urgent items than the one below: they fill the
	// candidates of the plan.
	exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
		SELECT a.tenant_id, a.id, 'subdomain_takeover', 't', 'fill-' || a.name, 'posture-test', 'medium', 'active'
		FROM assets a WHERE a.tenant_id = $1 ORDER BY a.name LIMIT 210`, tid.String())
	low := shared.NewID()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'low.example.com', 'subdomain', 'public', 'low')`,
		low.String(), tid.String())
	for _, sev := range []string{"critical", "high"} {
		exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
			VALUES ($1, $2, 'port_open', 't', $3, 'posture-test', $3, 'active')`, tid.String(), low.String(), sev)
	}
	read := func() *postureapp.View {
		t.Helper()
		if _, err := repo.Rebuild(ctx, tid); err != nil {
			t.Fatal(err)
		}
		v, err := svc.ReadForScope(ctx, tid, nil)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := read()
	if len(v.Plan.Steps) == 0 || v.Plan.Steps[0].Item.AssetID != low.String() {
		t.Fatalf("grade %d %s, plan = %+v", v.Score.Value, v.Score.Grade, v.Plan)
	}
	step := v.Plan.Steps[0]
	if step.Item.Critical != 1 || step.Item.High != 1 || step.Item.Issues != 2 {
		t.Errorf("item = %+v", step.Item)
	}
	exec(`UPDATE exposure_events SET state = 'resolved' WHERE tenant_id = $1 AND asset_id = $2`, tid.String(), low.String())
	if after := read(); after.Score.Value != step.ScoreAfter {
		t.Errorf("score after the step = %d, with both closed = %d", step.ScoreAfter, after.Score.Value)
	}
}
