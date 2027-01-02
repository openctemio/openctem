package sensorpairing_test

// Where the new sensor stands, said at the approval or by the installer's
// token.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (f *fixture) positionOf(s *sensor) string {
	f.t.Helper()
	ident := f.status(s).Identity
	if ident == nil {
		f.t.Fatal("not approved")
	}
	var p string
	if err := f.db.QueryRowContext(context.Background(), `SELECT COALESCE(position, '') FROM sensors WHERE id = $1`, ident.SensorID).Scan(&p); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func TestPairing_ApproveSetsPosition_DB(t *testing.T) {
	f := newFixture(t)
	f.withTenantsAndAudit()
	a := f.org("org-position")
	f.cleanAudit(a.TenantID)
	for _, want := range []sensordom.Position{sensordom.PositionInside, sensordom.PositionOutside, sensordom.PositionUnknown} {
		id, s := f.expected(a, "pos-"+string(want))
		in := approve(a, "")
		in.Name, in.Position = "sensor-"+string(want), "edge"
		if _, err := f.approveP(context.Background(), a, id, in); !errors.Is(err, sensorpairing.ErrInvalid) {
			t.Fatalf("an unknown position: %v", err)
		}
		in.Position = want
		if _, err := f.approveP(context.Background(), a, id, in); err != nil {
			t.Fatalf("approve %q: %v", want, err)
		}
		if got := f.positionOf(s); got != string(want) {
			t.Errorf("position = %q, want %q", got, want)
		}
		n := f.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'sensor.pairing_approved'
			AND resource_name = $2 AND COALESCE(metadata->>'position', '') = $3`, a.TenantID.String(), in.Name, string(want))
		if n != 1 {
			t.Errorf("%q: %d audit entries with the position", want, n)
		}
	}
}

// The installer's token places the bundled sensor; the sensor that uses it
// says nothing about it.
func TestInstanceEnrollment_TokenSetsPosition_DB(t *testing.T) {
	f := newFixture(t)
	sink := &auditSink{}
	f.svc.SetAdminAudit(sink)
	if _, err := f.svc.IssueInstanceToken(context.Background(), sensorpairing.IssueInstanceTokenInput{
		Name: "x", Reason: "r", Position: "edge"}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("an unknown position: %v", err)
	}
	for _, want := range []sensordom.Position{sensordom.PositionInside, sensordom.PositionUnknown} {
		token := f.issueAt(sink, time.Hour/2, want)
		s := newSensor(1)
		if err := f.startWithToken(s, token); err != nil {
			t.Fatal(err)
		}
		f.reveal(s)
		if got := f.positionOf(s); got != string(want) {
			t.Errorf("position = %q, want %q", got, want)
		}
	}
}
