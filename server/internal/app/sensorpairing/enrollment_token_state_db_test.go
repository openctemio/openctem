package sensorpairing_test

// A request started with an organization enrollment token is approved only
// while the token still authorizes it: revoking the token, its expiry, or
// its creator leaving the organization (for an automatic approval in the
// creator's name) stops requests already in flight, both at the sensor's
// reveal and when an administrator approves. Such requests leave the
// pending list.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

func (f *fixture) revealErr(s *sensor) error {
	f.t.Helper()
	id, _ := shared.IDFromString(s.resp.PairingID)
	return f.svc.Reveal(context.Background(), id, s.thumb(), pairing.RevealRequest{SensorNonce: pairing.Encode(s.nonce)})
}

func (f *fixture) notApproved(s *sensor, why string) {
	f.t.Helper()
	if st := f.status(s); st.Status == pairing.StatusApproved || st.Identity != nil {
		f.t.Fatalf("%s: the sensor was approved: %+v", why, st)
	}
	var n int
	if err := f.db.QueryRowContext(context.Background(), `SELECT count(*) FROM sensors s
		JOIN sensor_pairings p ON p.sensor_id = s.id WHERE p.id = $1`, s.resp.PairingID).Scan(&n); err == nil && n != 0 {
		f.t.Fatalf("%s: a sensor row was created", why)
	}
}

func (f *fixture) pendingCount(a sensorpairing.Actor) int {
	f.t.Helper()
	pend, err := f.svc.ListPending(context.Background(), a)
	if err != nil {
		f.t.Fatalf("list pending: %v", err)
	}
	return len(pend)
}

// Revoked while an administrator's approval was pending: not listed, not
// approvable.
func TestEnrollmentToken_RevokedWhilePending_NotApprovable_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	ctx := context.Background()
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "revoke-pending", RequireApproval: true})
	s := newSensor(1)
	if err := f.enroll(s, v.Token, "203.0.113.70"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	f.reveal(s)
	if n := f.pendingCount(a); n != 1 {
		t.Fatalf("pending before revoke = %d, want 1", n)
	}
	tid, _ := shared.IDFromString(v.ID)
	if _, err := f.svc.RevokeEnrollmentToken(ctx, a, tid); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n := f.pendingCount(a); n != 0 {
		t.Fatalf("a request of a revoked token is still listed for approval (%d)", n)
	}
	pid, _ := shared.IDFromString(s.resp.PairingID)
	if _, err := f.approveP(ctx, a, pid, approve(a, "")); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approve after revoke: %v, want ErrNotFound", err)
	}
	f.notApproved(s, "revoked token, administrator approval")
}

// Expired while an administrator's approval was pending: not listed, not
// approvable.
func TestEnrollmentToken_ExpiredWhilePending_NotApprovable_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	ctx := context.Background()
	f.now = time.Now().UTC()
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "expire-pending", TTL: time.Hour, RequireApproval: true})
	f.now = f.now.Add(55 * time.Minute)
	s := newSensor(2)
	if err := f.enroll(s, v.Token, "203.0.113.71"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	f.reveal(s)
	if n := f.pendingCount(a); n != 1 {
		t.Fatalf("pending before expiry = %d, want 1", n)
	}
	f.now = f.now.Add(6 * time.Minute) // past the token's expiry, inside the request's window
	if n := f.pendingCount(a); n != 0 {
		t.Fatalf("a request of an expired token is still listed for approval (%d)", n)
	}
	pid, _ := shared.IDFromString(s.resp.PairingID)
	if _, err := f.approveP(ctx, a, pid, approve(a, "")); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approve after expiry: %v, want ErrNotFound", err)
	}
	f.notApproved(s, "expired token, administrator approval")
}

// Expired between start and reveal of an automatic-approval token: the
// reveal is refused and nothing is approved.
func TestEnrollmentToken_ExpiredBeforeReveal_NotAutoApproved_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	f.now = time.Now().UTC()
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "expire-auto", TTL: time.Hour})
	f.now = f.now.Add(55 * time.Minute)
	s := newSensor(3)
	if err := f.enroll(s, v.Token, "203.0.113.72"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	f.now = f.now.Add(6 * time.Minute)
	if err := f.revealErr(s); !errors.Is(err, sensorpairing.ErrEnrollmentRefused) {
		t.Fatalf("reveal after expiry: %v, want the uniform refusal", err)
	}
	f.notApproved(s, "expired token, automatic approval")
}

// The creator left the organization between start and reveal: the
// automatic approval in the creator's name is refused.
func TestEnrollmentToken_CreatorLeftBeforeReveal_NotAutoApproved_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "creator-left"})
	s := newSensor(4)
	if err := f.enroll(s, v.Token, "203.0.113.73"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = $1 AND user_id = $2`, a.TenantID.String(), a.UserID.String())
	if err := f.revealErr(s); !errors.Is(err, sensorpairing.ErrEnrollmentRefused) {
		t.Fatalf("reveal after the creator left: %v, want the uniform refusal", err)
	}
	f.notApproved(s, "creator left, automatic approval")
}

// Control: a token still valid keeps working for both flows.
func TestEnrollmentToken_StillValid_Approves_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	ctx := context.Background()
	auto := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "valid-auto"})
	s := newSensor(5)
	if err := f.enroll(s, auto.Token, "203.0.113.74"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	f.reveal(s)
	if st := f.status(s); st.Status != pairing.StatusApproved || st.Identity == nil {
		t.Fatalf("valid automatic token not approved: %+v", st)
	}
	manual := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "valid-manual", RequireApproval: true})
	m := newSensor(6)
	if err := f.enroll(m, manual.Token, "203.0.113.75"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	f.reveal(m)
	pid, _ := shared.IDFromString(m.resp.PairingID)
	if _, err := f.approveP(ctx, a, pid, approve(a, "")); err != nil {
		t.Fatalf("valid token, administrator approval: %v", err)
	}
	if st := f.status(m); st.Status != pairing.StatusApproved {
		t.Fatalf("after approval: %+v", st)
	}
}
