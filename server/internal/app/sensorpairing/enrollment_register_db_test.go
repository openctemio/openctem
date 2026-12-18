package sensorpairing_test

// An organization enrollment token the installer generated
// (bootstrap-admin connector-token -from-env): only its keyed hash is stored,
// a second run with the same value changes nothing, a sensor enrolls with it
// into that organization only, and the same value cannot be registered for
// another organization.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const installerToken = "octe_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7dEf0hIj3kLm6nO"

func TestRegisterEnrollmentToken_DB(t *testing.T) {
	if len(installerToken) != len("octe_")+49 {
		t.Fatalf("fixture token width %d", len(installerToken))
	}
	f, a := enrollmentFixture(t)
	ctx := context.Background()
	in := sensorpairing.CreateEnrollmentTokenInput{Name: "platform-tenable-sc", TTL: 720 * time.Hour, MaxUses: 1}

	v, existing, err := f.svc.RegisterEnrollmentToken(ctx, a, in, installerToken)
	if err != nil || existing {
		t.Fatalf("register: %v existing=%v", err, existing)
	}
	if v.Token != "" || v.State != sensordom.EnrollmentTokenActive || v.MaxUses != 1 {
		t.Fatalf("view carries the token or is wrong: %+v", v)
	}
	var clear int
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensor_enrollment_tokens WHERE token_hash = $1 OR token_hint = $1`,
		installerToken).Scan(&clear)
	if clear != 0 {
		t.Fatal("the token is stored in clear")
	}

	// The installer runs again: same row, nothing new.
	again, existing, err := f.svc.RegisterEnrollmentToken(ctx, a, in, installerToken)
	if err != nil || !existing || again.ID != v.ID {
		t.Fatalf("second run: %+v existing=%v %v", again, existing, err)
	}
	list, err := f.svc.ListEnrollmentTokens(ctx, a)
	if err != nil || len(list) != 1 {
		t.Fatalf("tokens after two runs: %d %v", len(list), err)
	}

	// Another organization cannot register (or learn about) the same value.
	b := f.org("org-other-" + shared.NewID().String()[:8])
	f.member(b)
	if vb, _, err := f.svc.RegisterEnrollmentToken(ctx, b, in, installerToken); err == nil {
		t.Fatalf("the same token registered for a second organization: %+v", vb)
	} else if vb != nil {
		t.Fatalf("a refusal returned a view: %+v", vb)
	}

	// Malformed values are refused before anything is stored.
	for _, bad := range []string{"", "octe_short", "octs_" + installerToken[5:], installerToken[:len(installerToken)-1] + "!"} {
		if _, _, err := f.svc.RegisterEnrollmentToken(ctx, a, in, bad); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("malformed %q: %v", bad, err)
		}
	}

	// The connector enrolls with it into the organization; the run after
	// that sees it spent.
	s := newSensor(7)
	if err := f.enroll(s, installerToken, "203.0.113.40"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if n := f.useCount(v.ID); n != 1 {
		t.Fatalf("use count %d", n)
	}
	spent, existing, err := f.svc.RegisterEnrollmentToken(ctx, a, in, installerToken)
	if err != nil || !existing || spent.UseCount != 1 || !strings.EqualFold(spent.ID, v.ID) {
		t.Fatalf("after enrollment: %+v existing=%v %v", spent, existing, err)
	}
}
