package postgres

// From where a finding was seen (docs/architecture/finding-sightings.md):
// the position is the one the sensor had when it took the command, a moved
// sensor does not change earlier results, and nothing but a stated "outside"
// or results brought in from the internet counts as the view from outside.

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// takenJob queues a job and lets the sensor take it through the real claim.
func (f *receiptFixture) takenJob(sensorID shared.ID) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO commands (id, tenant_id, type, status, payload) VALUES ($1, $2, 'scan', 'pending', '{}')`,
		id.String(), f.tenant.String()); err != nil {
		f.t.Fatal(err)
	}
	if ok, err := NewCommandRepository(&DB{DB: f.db}).ClaimForSensor(f.ctx, f.tenant, id, sensorID.String()); err != nil || !ok {
		f.t.Fatalf("claim: %v %v", ok, err)
	}
	return id
}

func (f *receiptFixture) position(sensorID shared.ID, p sensor.Position) {
	f.t.Helper()
	if err := NewSensorRepository(&DB{DB: f.db}).SetPosition(f.ctx, f.tenant, sensorID, p); err != nil {
		f.t.Fatalf("set position: %v", err)
	}
}

func jobReport(tenant, cmd, sensorID shared.ID, fps ...string) *ingestreceipt.Delta {
	return &ingestreceipt.Delta{TenantID: tenant, Source: ingestreceipt.Source{Kind: ingestreceipt.SourceCommand, CommandID: &cmd},
		Tool: "nuclei", Instance: ingestreceipt.Instance{Kind: ingestreceipt.InstanceSensor, ID: sensorID.String()},
		Vantage: ingestreceipt.VantageSensor, Reports: 1, StillDetected: fps}
}

func (f *receiptFixture) scannedFrom(finding shared.ID) []string {
	f.t.Helper()
	rows := f.sightings(finding)
	if len(rows) != 1 {
		f.t.Fatalf("sightings = %d, want 1", len(rows))
	}
	return rows[0].ScannedFrom()
}

// outside reports whether the findings list's seen_from_outside filter
// returns the finding.
func (f *receiptFixture) outside(finding shared.ID) bool {
	f.t.Helper()
	w, err := sightingWhere(f.t, f.adminOf(f.tenant), "seen_from_outside=true")
	if err != nil {
		f.t.Fatal(err)
	}
	args := append(slices.Clone(w.Args), finding.String())
	return f.count(`SELECT count(*) FROM findings WHERE `+w.SQL+` AND id = $`+strconv.Itoa(len(args)), args...) == 1
}

func (f *receiptFixture) adminOf(tenant shared.ID) filterspec.Actor {
	f.t.Helper()
	a, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: shared.NewID(), IsAdmin: true,
		Has: func(string) bool { return true }})
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestSightingPosition_KeptWhenTheSensorMoves_DB(t *testing.T) {
	f := newReceiptFixture(t)
	s := f.sensor(f.tenant)
	finding := f.finding(f.tenant, f.asset, "fp-pos", "new")
	f.position(s, sensor.PositionInside)
	job := f.takenJob(s)

	// Moved while the job runs: the job was done from inside.
	f.position(s, sensor.PositionOutside)
	f.record(jobReport(f.tenant, job, s, "fp-pos"))
	if got := f.scannedFrom(finding); !slices.Equal(got, []string{"inside"}) || f.outside(finding) {
		t.Fatalf("a job taken inside, reported after the move: %v, outside %v", got, f.outside(finding))
	}

	// A job taken after the move counts as outside and keeps the inside.
	f.record(jobReport(f.tenant, f.takenJob(s), s, "fp-pos"))
	got := f.sightings(finding)[0]
	if !slices.Equal(got.ScannedFrom(), []string{"outside", "inside"}) || !f.outside(finding) || !got.OutsideSeenAt.After(*got.InsideSeenAt) {
		t.Fatalf("after a job from outside: %+v", got)
	}
	was := *got.OutsideSeenAt

	// Back inside: the view from outside keeps its own, older time.
	f.position(s, sensor.PositionInside)
	f.record(jobReport(f.tenant, f.takenJob(s), s, "fp-pos"))
	if got = f.sightings(finding)[0]; !got.OutsideSeenAt.Equal(was) || !got.InsideSeenAt.After(was) {
		t.Fatalf("the time of the outside view moved with an inside report: %+v", got)
	}
}

// A sensor nobody has answered for, before and after somebody does.
func TestSightingPosition_UnsetNeverCountsAsOutside_DB(t *testing.T) {
	f := newReceiptFixture(t)
	s := f.sensor(f.tenant)
	finding := f.finding(f.tenant, f.asset, "fp-unset", "new")
	job := f.takenJob(s)
	f.record(jobReport(f.tenant, job, s, "fp-unset"))
	if got := f.scannedFrom(finding); !slices.Equal(got, []string{"unknown"}) || f.outside(finding) {
		t.Fatalf("unset: %v", got)
	}
	// The answer does not reach back to a job taken without it.
	f.position(s, sensor.PositionOutside)
	f.record(jobReport(f.tenant, job, s, "fp-unset"))
	if got := f.scannedFrom(finding); !slices.Equal(got, []string{"unknown"}) || f.outside(finding) {
		t.Fatalf("a job taken before the answer was relabelled: %v", got)
	}

	// A command that has gone to another sensor since says nothing about
	// the one reporting.
	other := f.sensor(f.tenant)
	f.position(other, sensor.PositionOutside)
	taken := f.takenJob(other)
	unset := f.sensor(f.tenant)
	late := f.finding(f.tenant, f.asset, "fp-other-holder", "new")
	f.record(jobReport(f.tenant, taken, unset, "fp-other-holder"))
	if f.outside(late) {
		t.Fatal("a report got the position of another sensor")
	}
}

func TestSightingPosition_ByVantage_DB(t *testing.T) {
	f := newReceiptFixture(t)
	s := f.sensor(f.tenant)
	f.position(s, sensor.PositionOutside)
	sensorInst := ingestreceipt.Instance{Kind: ingestreceipt.InstanceSensor, ID: s.String()}
	own := ingestreceipt.Source{Kind: ingestreceipt.SourceSensor, Ref: "r"}
	link := ingestreceipt.Source{Kind: ingestreceipt.SourceConnector, Ref: "page-1"}
	for name, c := range map[string]struct {
		src     ingestreceipt.Source
		inst    ingestreceipt.Instance
		vantage ingestreceipt.Vantage
		want    []string
	}{
		"the sensor's own report":      {own, sensorInst, ingestreceipt.VantageSensor, []string{"outside"}},
		"a report of unknown time":     {own, sensorInst, ingestreceipt.VantageUnknown, []string{"unknown"}},
		"brought in from the internet": {link, ingestreceipt.Instance{Kind: ingestreceipt.InstanceConnector, ID: "outside-link"}, ingestreceipt.VantageOutside, []string{"outside"}},
		"a connector":                  {link, ingestreceipt.Instance{Kind: ingestreceipt.InstanceConnector, ID: "defectdojo"}, ingestreceipt.VantageUnknown, nil},
	} {
		t.Run(name, func(t *testing.T) {
			fp := "fp-v-" + name
			finding := f.finding(f.tenant, f.asset, fp, "new")
			f.record(&ingestreceipt.Delta{TenantID: f.tenant, Source: c.src, Instance: c.inst, Vantage: c.vantage,
				Tool: "nuclei", Reports: 1, StillDetected: []string{fp}})
			if got := f.scannedFrom(finding); !slices.Equal(got, c.want) || f.outside(finding) != slices.Contains(c.want, "outside") {
				t.Fatalf("%v, outside %v; want %v", got, f.outside(finding), c.want)
			}
		})
	}
}

// A repeat within one receipt may add the side that is missing and counts
// once.
func TestSightingPosition_RepeatsCountOnce_DB(t *testing.T) {
	f := newReceiptFixture(t)
	s := f.sensor(f.tenant)
	finding := f.finding(f.tenant, f.asset, "fp-rep", "new")
	job := f.takenJob(s)
	f.record(jobReport(f.tenant, job, s, "fp-rep"))
	if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET sensor_position = 'outside' WHERE id = $1`, job.String()); err != nil {
		t.Fatal(err)
	}
	f.record(jobReport(f.tenant, job, s, "fp-rep"))
	f.record(jobReport(f.tenant, job, s, "fp-rep"))
	got := f.sightings(finding)[0]
	if got.SeenCount != 1 || !slices.Equal(got.ScannedFrom(), []string{"outside"}) {
		t.Fatalf("seen %d times from %v, want once from outside", got.SeenCount, got.ScannedFrom())
	}
}

// Merging two findings keeps that one of them was seen from outside, also
// when both have the same source.
func TestSightingPosition_MergeKeepsBothSides_DB(t *testing.T) {
	f := newReceiptFixture(t)
	s := f.sensor(f.tenant)
	keep, lose := f.finding(f.tenant, f.asset, "fp-keep", "new"), f.finding(f.tenant, f.asset, "fp-lose", "new")
	f.position(s, sensor.PositionInside)
	f.record(jobReport(f.tenant, f.takenJob(s), s, "fp-keep"))
	f.position(s, sensor.PositionOutside)
	f.record(jobReport(f.tenant, f.takenJob(s), s, "fp-lose"))
	if err := (&DB{DB: f.db}).Transaction(f.ctx, func(tx *sql.Tx) error {
		return mergeFindingInto(f.ctx, tx, f.tenant.String(), keep.String(), lose.String(), causeAssetMerge)
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.scannedFrom(keep); !slices.Equal(got, []string{"outside", "inside"}) || !f.outside(keep) {
		t.Fatalf("after the merge: %v", got)
	}
}

// Another organization's sightings never answer the filter, and the filter
// reads the index of outside sightings.
func TestSightingPosition_FilterTenantAndPlan_DB(t *testing.T) {
	f := newReceiptFixture(t)
	s := f.sensor(f.tenant)
	f.position(s, sensor.PositionOutside)
	f.finding(f.tenant, f.asset, "fp-tenant", "new")
	f.record(jobReport(f.tenant, f.takenJob(s), s, "fp-tenant"))
	for _, c := range []struct {
		tenant shared.ID
		query  string
	}{{seedTestTenant(f.ctx, t, f.db), "seen_from_outside=true"}, {f.tenant, "seen_from_outside=false"}} {
		w, err := sightingWhere(t, f.adminOf(c.tenant), c.query)
		if err != nil {
			t.Fatal(err)
		}
		if n := f.count(`SELECT count(*) FROM findings WHERE `+w.SQL, w.Args...); n != 0 {
			t.Errorf("%s of %s returned %d findings, want none", c.query, c.tenant, n)
		}
	}
	w, err := sightingWhere(t, f.adminOf(f.tenant), "seen_from_outside=true")
	if err != nil {
		t.Fatal(err)
	}
	p := explainPlan(t, f, w)
	if !strings.Contains(p, "idx_finding_sightings_outside") || strings.Contains(p, "Seq Scan on finding_sightings") {
		t.Errorf("plan:\n%s", p)
	}
}

// The position has one writer: another organization and a revoked sensor are
// not found, and the sensor's generic update leaves it.
func TestSetSensorPosition_OnlyOwnLiveSensor_DB(t *testing.T) {
	f := newReceiptFixture(t)
	repo := NewSensorRepository(&DB{DB: f.db})
	s := f.sensor(f.tenant)
	f.position(s, sensor.PositionInside)
	if err := repo.SetPosition(f.ctx, seedTestTenant(f.ctx, t, f.db), s, sensor.PositionOutside); err == nil {
		t.Error("another organization set the position")
	}
	row, err := repo.GetByID(f.ctx, s)
	if err != nil || row.Position != sensor.PositionInside {
		t.Fatalf("position = %q, %v", row.Position, err)
	}
	row.Position = sensor.PositionOutside
	if err := repo.Update(f.ctx, row); err != nil {
		t.Fatal(err)
	}
	if row, err = repo.GetByID(f.ctx, s); err != nil || row.Position != sensor.PositionInside {
		t.Errorf("the generic update wrote the position: %q, %v", row.Position, err)
	}
	if _, err := f.db.ExecContext(f.ctx, `UPDATE sensors SET status = 'revoked' WHERE id = $1`, s.String()); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetPosition(f.ctx, f.tenant, s, sensor.PositionOutside); err == nil {
		t.Error("a revoked sensor was moved")
	}
}

// An upgrade leaves every sensor and command not known.
func TestSensorPositionMigration_LeavesRowsUnknown_DB(t *testing.T) {
	const dir = "../../../migrations"
	v, last := testdb.MigrationVersion(t, dir, "sensor_position"), testdb.MigrationVersion(t, dir, "finding_sightings_outside_index")
	db := testdb.EmptyDatabase(t, "sensor_position")
	testdb.Migrate(t, db, dir, 0, v-1, false)
	tenant, id := shared.NewID().String(), shared.NewID().String()
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'p', 'p')`, tenant)
	mustExec(t, db, `INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, ip_address)
		VALUES ($1, $2, 'old', 'h', 'p', 'active', '10.0.0.5')`, id, tenant)
	mustExec(t, db, `INSERT INTO commands (tenant_id, type, status, payload, sensor_id) VALUES ($1, 'scan', 'running', '{}', $2)`, tenant, id)
	testdb.Migrate(t, db, dir, v, last, false)
	for _, q := range []string{`SELECT count(*) FROM sensors WHERE position IS NULL`, `SELECT count(*) FROM commands WHERE sensor_position IS NULL`} {
		var n int
		if err := db.QueryRowContext(context.Background(), q).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s = %d, %v; want 1", q, n, err)
		}
	}
	if _, err := db.ExecContext(context.Background(), `UPDATE sensors SET position = 'edge'`); err == nil {
		t.Error("the database took a position that is neither inside nor outside")
	}
	testdb.Migrate(t, db, dir, v, last, true)
	testdb.Migrate(t, db, dir, v, last, false)
}
