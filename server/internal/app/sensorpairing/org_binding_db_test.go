package sensorpairing_test

// A codeless pairing request is for one organization (the sensor's join
// hint, the organization whose stale code it started with, or the
// installation's only one): only that organization can look it up, approve
// or refuse it by its code, and open requests are capped per organization.

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

func slugOf(a sensorpairing.Actor) string { return "pair-" + a.TenantID.String() }

// startOrg starts like f.start with a join hint, and returns the error.
func (f *fixture) startOrg(s *sensor, code, org string) error {
	f.t.Helper()
	resp, err := f.svc.Start(context.Background(), sensorpairing.StartInput{
		Request: pairing.StartRequest{Protocol: pairing.Version, PublicKey: pairing.Encode(s.pub()),
			Commitment: pairing.Encode(s.commitment), Code: code, Organization: org,
			Host: pairing.HostFacts{Hostname: "scan01", OS: "linux", Arch: "amd64", SensorVersion: "0.10.0"}},
		PublicKey: s.pub(), SourceIP: net.ParseIP("203.0.113.9"),
	})
	if err != nil {
		return err
	}
	if s.platformPub, s.pNonce, err = pairing.VerifyStart(resp, s.pub(), s.commitment, "", sensorsig.Thumbprint); err != nil {
		f.t.Fatalf("platform signature: %v", err)
	}
	s.resp = resp
	return nil
}

func TestPairing_CodelessNeedsAnOrganizationOnSeveralOrgs_DB(t *testing.T) {
	f := newFixture(t)
	f.multiOrg = true
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")

	if err := f.startOrg(newSensor(101), "", ""); !errors.Is(err, sensorpairing.ErrOrganizationRequired) {
		t.Fatalf("codeless start without an organization: %v", err)
	}
	// A code nobody made gets the answer an open code gets (no oracle), but
	// the new request is for no organization: nobody can claim it.
	s := newSensor(102)
	if err := f.startOrg(s, "R5T7-K2M9", ""); err != nil {
		t.Fatalf("start with a code nobody made: %v", err)
	}
	f.reveal(s)
	for _, actor := range []sensorpairing.Actor{a, b} {
		if _, err := f.svc.Lookup(ctx, actor, s.resp.UserCode); !errors.Is(err, sensorpairing.ErrNotFound) {
			t.Fatalf("an unbound request was found: %v", err)
		}
	}
	// An organization the installation does not have: same answer, nobody
	// can claim it.
	u := newSensor(103)
	if err := f.startOrg(u, "", "no-such-organization"); err != nil {
		t.Fatalf("start naming an unknown organization: %v", err)
	}
	f.reveal(u)
	for _, actor := range []sensorpairing.Actor{a, b} {
		if _, err := f.svc.Lookup(ctx, actor, u.resp.UserCode); !errors.Is(err, sensorpairing.ErrNotFound) {
			t.Fatalf("a request for an unknown organization was found: %v", err)
		}
	}
	// A hint is never sent with an enrollment token, and is bounded.
	if _, err := f.svc.Start(ctx, sensorpairing.StartInput{Request: pairing.StartRequest{Protocol: pairing.Version,
		PublicKey: pairing.Encode(newSensor(104).pub()), Commitment: pairing.Encode(newSensor(104).commitment),
		EnrollmentToken: "octe_x", Organization: slugOf(a)}, PublicKey: newSensor(104).pub()}); !errors.Is(err, sensorpairing.ErrInvalid) {
		t.Fatalf("hint with a token: %v", err)
	}
}

func TestPairing_JoinHintBindsTheCodeToItsOrganization_DB(t *testing.T) {
	f := newFixture(t)
	f.multiOrg = true
	f.withTenantsAndAudit()
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")
	f.cleanAudit(a.TenantID, b.TenantID)

	s := newSensor(111)
	if err := f.startOrg(s, "", slugOf(a)); err != nil {
		t.Fatalf("start: %v", err)
	}
	f.reveal(s)
	id, _ := shared.IDFromString(s.resp.PairingID)
	code := s.resp.UserCode

	// Another organization holding the leaked code: look up, approve and
	// refuse all get the uniform not-found answer, and change nothing.
	if _, err := f.svc.Lookup(ctx, b, code); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("lookup by another organization: %v", err)
	}
	if _, err := f.approveP(ctx, b, id, approve(b, code)); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approval by another organization: %v", err)
	}
	if err := f.svc.Deny(ctx, b, id, code); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("refusal by another organization: %v", err)
	}
	// The repository re-checks the organization under the row lock.
	var hash string
	_ = f.db.QueryRowContext(ctx, `SELECT code_hash FROM sensor_pairings WHERE id = $1`, id.String()).Scan(&hash)
	repo := postgres.NewSensorPairingRepository(&postgres.DB{DB: f.db})
	if _, err := repo.Approve(ctx, sensordom.PairingApproval{PairingID: id, CodeHash: hash, TenantID: b.TenantID,
		ApprovedBy: b.UserID, Now: f.now, ConfirmBy: f.now.Add(time.Minute), SensorID: shared.NewID(), Name: "x",
		Type: sensordom.SensorTypeWorker, KeyID: shared.NewID()}, nil); !errors.Is(err, sensordom.ErrPairingNotFound) {
		t.Fatalf("repository approval by another organization: %v", err)
	}
	if st := f.status(s); st.Status != pairing.StatusPending || st.Identity != nil {
		t.Fatalf("another organization changed the request: %+v", st)
	}
	// The organization the request is for is told; the other one's log
	// confirms nothing.
	if n := f.auditCount(a.TenantID, "sensor.pairing_approved"); n < 2 {
		t.Fatalf("the intended organization was not told: %d", n)
	}
	if n := f.auditCount(b.TenantID, "sensor.pairing_approved"); n != 0 {
		t.Fatalf("the other organization's log names the request: %d", n)
	}
	// The intended organization pairs it.
	if _, err := f.svc.Lookup(ctx, a, code); err != nil {
		t.Fatalf("lookup by the intended organization: %v", err)
	}
	if _, err := f.approveP(ctx, a, id, approve(a, code)); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if st := f.status(s); st.Identity == nil || st.Identity.TenantID != a.TenantID.String() {
		t.Fatalf("approved into the wrong organization: %+v", st.Identity)
	}
}

func TestPairing_StaleCodeRequestIsForTheCodesOrganization_DB(t *testing.T) {
	f := newFixture(t)
	f.multiOrg = true
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")
	exp, err := f.svc.Expect(ctx, a, sensorpairing.ExpectInput{Name: "branch"})
	if err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(pairing.TTL + time.Second)
	s := newSensor(121)
	if err := f.startOrg(s, exp.Code, ""); err != nil {
		t.Fatalf("start with a stale code: %v", err)
	}
	if s.resp.UserCode == exp.Code {
		t.Fatal("a stale code was reused")
	}
	f.reveal(s)
	if _, err := f.svc.Lookup(ctx, b, s.resp.UserCode); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("another organization found the new request: %v", err)
	}
	if _, err := f.svc.Lookup(ctx, a, s.resp.UserCode); err != nil {
		t.Fatalf("the code's organization did not find the new request: %v", err)
	}
}

func TestPairing_OpenCapIsPerOrganization_DB(t *testing.T) {
	f := newFixture(t)
	f.multiOrg = true
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")
	f.svc.SetMaxOpen(2)
	defer f.svc.SetMaxOpen(sensorpairing.DefaultMaxOpen)
	for i := range 2 {
		if err := f.startOrg(newSensor(byte(130+i)), "", slugOf(a)); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if err := f.startOrg(newSensor(133), "", slugOf(a)); !errors.Is(err, sensorpairing.ErrCapacity) {
		t.Fatalf("start beyond the organization's cap: %v", err)
	}
	// Another organization is not affected.
	if err := f.startOrg(newSensor(134), "", slugOf(b)); err != nil {
		t.Fatalf("another organization's start: %v", err)
	}
	// A code the console made still pairs: the cap counts only codeless
	// requests.
	exp, err := f.svc.Expect(ctx, a, sensorpairing.ExpectInput{Name: "console"})
	if err != nil {
		t.Fatal(err)
	}
	c := newSensor(135)
	if err := f.startOrg(c, exp.Code, ""); err != nil {
		t.Fatalf("start with the console's code past the codeless cap: %v", err)
	}
	if c.resp.UserCode != exp.Code {
		t.Fatalf("the console's code was not used: %q", c.resp.UserCode)
	}
}

func TestPairing_SoleOrganizationAndUnboundRows_DB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.org("org-a")
	// One organization: a bare start is for it.
	s := newSensor(141)
	if err := f.startOrg(s, "", ""); err != nil {
		t.Fatalf("start: %v", err)
	}
	f.reveal(s)
	if _, err := f.svc.Lookup(ctx, a, s.resp.UserCode); err != nil {
		t.Fatalf("lookup on a one-organization install: %v", err)
	}
	// A request opened before the upgrade (no organization, no re-pair) is
	// claimable by nobody; the sensor opens a new one when it expires.
	f.exec(`UPDATE sensor_pairings SET org_hint_tenant_id = NULL WHERE id = $1`, s.resp.PairingID)
	if _, err := f.svc.Lookup(ctx, a, s.resp.UserCode); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("an unbound request was found: %v", err)
	}
	id, _ := shared.IDFromString(s.resp.PairingID)
	if _, err := f.approveP(ctx, a, id, approve(a, s.resp.UserCode)); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("an unbound request was approved: %v", err)
	}
	// A second organization appears: bare starts are refused from then on.
	b := f.org("org-b")
	f.multiOrg = true
	if err := f.startOrg(newSensor(142), "", ""); !errors.Is(err, sensorpairing.ErrOrganizationRequired) {
		t.Fatalf("bare start after a second organization: %v", err)
	}
	_ = b
}
