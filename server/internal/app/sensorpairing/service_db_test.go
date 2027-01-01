package sensorpairing_test

// Interactive pairing end to end against a migrated database
// (RFC-052 §4, threat model §6): a sensor and two organizations, every step
// and every refusal.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"net"
	"testing"
	"time"

	_ "github.com/lib/pq"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

const testSecret = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

type fakeStepUp struct {
	ok     bool
	opened int // step-up windows opened by an accepted proof
}

func (f *fakeStepUp) VerifySessionStepUp(context.Context, string, string, string, authapp.StepUpProof) (bool, error) {
	if f.ok {
		f.opened++
		return true, nil
	}
	return false, authapp.ErrStepUpFailed
}

func (f *fakeStepUp) StepUpMethodFor(context.Context, string, string) (authapp.StepUpMethod, error) {
	return authapp.StepUpTOTP, nil
}

type fixture struct {
	t       *testing.T
	db      *sql.DB
	svc     *sensorpairing.Service
	sensors *sensorapp.SensorService
	stepUp  *fakeStepUp
	now     time.Time
	// sole is the organization a codeless start without a join hint is
	// for: the first org the test creates, as on an installation with one
	// organization. nil: the installation has several.
	sole *shared.ID
	// multiOrg makes the installation one with several organizations.
	multiOrg bool
}

// fixtureOrgs resolves join hints against the test database and reports
// the fixture's sole organization.
type fixtureOrgs struct{ f *fixture }

func (o fixtureOrgs) OrganizationIDBySlug(ctx context.Context, slug string) (shared.ID, bool, error) {
	var id string
	if err := o.f.db.QueryRowContext(ctx, `SELECT id FROM tenants WHERE slug = $1`, slug).Scan(&id); err != nil {
		return shared.ID{}, false, nil //nolint:nilerr // not found
	}
	tid, err := shared.IDFromString(id)
	return tid, err == nil, err
}

func (o fixtureOrgs) SoleOrganizationID(context.Context) (shared.ID, bool, error) {
	if o.f.multiOrg || o.f.sole == nil {
		return shared.ID{}, false, nil
	}
	return *o.f.sole, true, nil
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqldb, err := sql.Open("postgres", url)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	if err := sqldb.Ping(); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	db := &postgres.DB{DB: sqldb}
	sensorRepo := postgres.NewSensorRepository(db)
	sensors := sensorapp.NewSensorService(sensorRepo, nil, logger.NewNop())
	sensors.SetSigningKeyRepository(postgres.NewSensorSigningKeyRepository(db))
	svc, err := sensorpairing.NewService(postgres.NewSensorPairingRepository(db), sensorRepo, testSecret, "pepper-for-tests", logger.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: sqldb, svc: svc, sensors: sensors, stepUp: &fakeStepUp{ok: true}, now: time.Now()}
	svc.SetStepUp(f.stepUp)
	svc.SetEvents(sensors)
	svc.SetClock(func() time.Time { return f.now })
	svc.SetOrganizations(fixtureOrgs{f})
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// org creates a tenant and an admin user, and returns the actor.
func (f *fixture) org(name string) sensorpairing.Actor {
	f.t.Helper()
	tid, uid := shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`, tid.String(), name, "pair-"+tid.String())
	if f.sole == nil {
		f.sole = &tid
	}
	f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'pair admin')`, uid.String(), uid.String()+"@pair.test")
	f.t.Cleanup(func() {
		ctx := context.Background()
		_, _ = f.db.ExecContext(ctx, `DELETE FROM sensor_pairings WHERE tenant_id = $1 OR approved_by = $2 OR denied_by = $2`, tid.String(), uid.String())
		_, _ = f.db.ExecContext(ctx, `DELETE FROM sensors WHERE tenant_id = $1`, tid.String())
		_, _ = f.db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tid.String())
		_, _ = f.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, uid.String())
	})
	return sensorpairing.Actor{TenantID: tid, UserID: uid, Email: "admin@" + name, IP: "198.51.100.7"}
}

// sensor is the sensor side of the protocol, as sdk-go runs it.
type sensor struct {
	key         ed25519.PrivateKey
	nonce       []byte
	commitment  []byte
	resp        *pairing.StartResponse
	platformPub ed25519.PublicKey
	pNonce      []byte
}

// newSensor makes a fresh key (seed only labels the call site): keys are
// unique for ever (sensor_keys.thumbprint), so tests never reuse one.
func newSensor(seed byte) *sensor {
	_ = seed
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	n := make([]byte, 32)
	_, _ = rand.Read(n)
	return &sensor{key: k, nonce: n, commitment: pairing.Commit(n)}
}

func (s *sensor) pub() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }
func (s *sensor) thumb() string          { return sensorsig.Thumbprint(s.pub()) }
func (s *sensor) sas() string {
	return pairing.ComputeSAS(s.pub(), s.platformPub, s.nonce, s.pNonce).String()
}

func (f *fixture) start(s *sensor, code, repair string) {
	f.t.Helper()
	resp, err := f.svc.Start(context.Background(), sensorpairing.StartInput{
		Request: pairing.StartRequest{Protocol: pairing.Version, PublicKey: pairing.Encode(s.pub()),
			Commitment: pairing.Encode(s.commitment), Code: code, SensorID: repair,
			Host: pairing.HostFacts{Hostname: "scan01\u202e", OS: "linux", Arch: "amd64", SensorVersion: "0.10.0"}},
		PublicKey: s.pub(), SourceIP: net.ParseIP("203.0.113.9"),
	})
	if err != nil {
		f.t.Fatalf("start: %v", err)
	}
	// The sensor verifies the platform's signature (MITM: threat 3).
	if s.platformPub, s.pNonce, err = pairing.VerifyStart(resp, s.pub(), s.commitment, "", sensorsig.Thumbprint); err != nil {
		f.t.Fatalf("platform signature: %v", err)
	}
	s.resp = resp
}

func (f *fixture) reveal(s *sensor) {
	f.t.Helper()
	id, _ := shared.IDFromString(s.resp.PairingID)
	if err := f.svc.Reveal(context.Background(), id, s.thumb(), pairing.RevealRequest{SensorNonce: pairing.Encode(s.nonce)}); err != nil {
		f.t.Fatalf("reveal: %v", err)
	}
}

func (f *fixture) confirm(s *sensor, ident *pairing.Identity) (*pairing.StatusResponse, error) {
	id, _ := shared.IDFromString(s.resp.PairingID)
	sig := ed25519.Sign(s.key, pairing.ConfirmTranscript(s.resp.PairingID, ident.SensorID, ident.TenantID, s.thumb()))
	return f.svc.Confirm(context.Background(), id, s.thumb(), pairing.ConfirmRequest{SensorID: ident.SensorID, KeyID: s.thumb(), Signature: pairing.Encode(sig)})
}

func (f *fixture) status(s *sensor) *pairing.StatusResponse {
	f.t.Helper()
	id, _ := shared.IDFromString(s.resp.PairingID)
	st, err := f.svc.Status(context.Background(), id, s.thumb())
	if err != nil {
		f.t.Fatalf("status: %v", err)
	}
	return st
}

// hostPick stands for "the fingerprint the host shows": approveP replaces
// it with the request's SAS read from the database.
const hostPick = "<the host's fingerprint>"

func approve(a sensorpairing.Actor, code string) sensorpairing.ApproveInput {
	return sensorpairing.ApproveInput{Code: code, Fingerprint: hostPick, OrganizationID: a.TenantID.String(), StepUp: authapp.StepUpProof{TOTP: "123456"}, Name: "dmz-01"}
}

// approveP approves like an administrator who picked the fingerprint the
// host shows (hostPick), or exactly what the input says otherwise.
func (f *fixture) approveP(ctx context.Context, a sensorpairing.Actor, id shared.ID, in sensorpairing.ApproveInput) (*sensorpairing.View, error) {
	if in.Fingerprint == hostPick {
		var sas sql.NullString
		_ = f.db.QueryRowContext(ctx, `SELECT sas FROM sensor_pairings WHERE id = $1`, id.String()).Scan(&sas)
		in.Fingerprint = sas.String
		if in.Fingerprint == "" {
			in.Fingerprint = "000 · none · none · none"
		}
	}
	return f.svc.Approve(ctx, a, id, in)
}

func TestPairing_ForwardFlowAndRefusals_DB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")
	s := newSensor(1)
	f.start(s, "", "")
	code := s.resp.UserCode
	if len(code) != 9 {
		t.Fatalf("user code %q", code)
	}
	id, _ := shared.IDFromString(s.resp.PairingID)

	// Not revealed yet: no SAS, so nothing to approve (uniform 404).
	if _, err := f.svc.Lookup(ctx, a, code); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("lookup before reveal: %v", err)
	}
	// A wrong nonce does not open the commitment.
	if err := f.svc.Reveal(ctx, id, s.thumb(), pairing.RevealRequest{SensorNonce: pairing.Encode(bytes.Repeat([]byte{9}, 32))}); err == nil {
		t.Fatal("a wrong nonce revealed")
	}
	f.reveal(s)

	v, err := f.svc.Lookup(ctx, a, code)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	// Both sides show the same fingerprint (threat 2/3).
	if v.SAS != s.sas() || v.KeyFingerprint != pairing.KeyFingerprint(s.thumb()) {
		t.Fatalf("SAS mismatch: platform %q sensor %q", v.SAS, s.sas())
	}
	if v.SourceIP != "203.0.113.9" || v.HostFacts.Hostname != "scan01" {
		t.Fatalf("host facts / source: %+v", v)
	}

	// Approval refusals: no fingerprint picked, failed step-up, no code,
	// wrong code.
	in := approve(a, code)
	in.Fingerprint = ""
	if _, err := f.approveP(ctx, a, id, in); !errors.Is(err, sensorpairing.ErrFingerprintRequired) {
		t.Fatalf("approve without fingerprint: %v", err)
	}
	f.stepUp.ok = false
	if _, err := f.approveP(ctx, a, id, approve(a, code)); !errors.Is(err, authapp.ErrStepUpFailed) {
		t.Fatalf("approve with failed step-up: %v", err)
	}
	f.stepUp.ok = true
	if _, err := f.approveP(ctx, a, id, approve(a, "")); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approve by id without the code: %v", err)
	}
	if _, err := f.approveP(ctx, a, id, approve(a, "AAAA-AAAA")); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approve with a wrong code: %v", err)
	}
	// A stolen code without the key cannot poll (threat 9).
	other := newSensor(2)
	if _, err := f.svc.Status(ctx, id, other.thumb()); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("poll with another key: %v", err)
	}

	if _, err := f.approveP(ctx, a, id, approve(a, code)); err != nil {
		t.Fatalf("approve: %v", err)
	}
	st := f.status(s)
	if st.Status != pairing.StatusApproved || st.Identity == nil || st.Identity.TenantID != a.TenantID.String() {
		t.Fatalf("status after approve: %+v", st)
	}
	// The key is pending until the sensor confirms.
	if _, _, err := f.sensors.SigningIdentity(ctx, s.thumb(), true); err == nil {
		t.Fatal("a pending key authenticated")
	}
	// The code is spent: another organization (or the same) finds nothing
	// (threat 5).
	if _, err := f.svc.Lookup(ctx, b, code); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("lookup of a used code from another org: %v", err)
	}
	if _, err := f.approveP(ctx, b, id, approve(b, code)); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("second approval: %v", err)
	}
	// A confirmation signed by another key is refused.
	bad := *s
	bad.key = other.key
	if _, err := f.confirm(&bad, st.Identity); err == nil {
		t.Fatal("confirm signed by another key")
	}
	if st, err = f.confirm(s, st.Identity); err != nil || st.Status != pairing.StatusCompleted {
		t.Fatalf("confirm: %v %+v", err, st)
	}
	ident, _, err := f.sensors.SigningIdentity(ctx, s.thumb(), true)
	if err != nil || ident.Sensor.TenantID == nil || *ident.Sensor.TenantID != a.TenantID || ident.Sensor.Name != "dmz-01" {
		t.Fatalf("active key: %v", err)
	}
	// Retried confirm is fine.
	if _, err := f.confirm(s, st.Identity); err != nil {
		t.Fatalf("retried confirm: %v", err)
	}
}

func TestPairing_Repair_DB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")
	first := newSensor(11)
	f.start(first, "", "")
	f.reveal(first)
	id, _ := shared.IDFromString(first.resp.PairingID)
	if _, err := f.approveP(ctx, a, id, approve(a, first.resp.UserCode)); err != nil {
		t.Fatal(err)
	}
	st := f.status(first)
	if _, err := f.confirm(first, st.Identity); err != nil {
		t.Fatal(err)
	}
	sensorID := st.Identity.SensorID

	// Re-pair with a new key.
	second := newSensor(12)
	f.start(second, "", sensorID)
	f.reveal(second)
	rid, _ := shared.IDFromString(second.resp.PairingID)
	// Another organization cannot see or claim it (cross-tenant: 404).
	if _, err := f.svc.Lookup(ctx, b, second.resp.UserCode); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("foreign re-pair lookup: %v", err)
	}
	if _, err := f.approveP(ctx, b, rid, approve(b, second.resp.UserCode)); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("foreign re-pair approve: %v", err)
	}
	v, err := f.svc.Lookup(ctx, a, second.resp.UserCode)
	if err != nil || v.RepairSensorID != sensorID {
		t.Fatalf("re-pair lookup: %v %+v", err, v)
	}
	// The sensor asked for the re-pair: the approver must name the sensor
	// it replaces the key of, checked before anything is written.
	if _, err := f.approveP(ctx, a, rid, approve(a, second.resp.UserCode)); !errors.Is(err, sensorpairing.ErrRepairNotAcknowledged) {
		t.Fatalf("re-pair approve without naming the sensor: %v", err)
	}
	in := approve(a, second.resp.UserCode)
	in.RepairSensorID = sensorID
	if _, err := f.approveP(ctx, a, rid, in); err != nil {
		t.Fatalf("re-pair approve: %v", err)
	}
	// The old key stops at approval (a stolen key must not wait).
	if _, _, err := f.sensors.SigningIdentity(ctx, first.thumb(), true); err == nil {
		t.Fatal("the old key still authenticates after re-pair")
	}
	st2 := f.status(second)
	if st2.Identity == nil || st2.Identity.SensorID != sensorID || !st2.Identity.Repair {
		t.Fatalf("re-pair identity: %+v", st2.Identity)
	}
	if _, err := f.confirm(second, st2.Identity); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.sensors.SigningIdentity(ctx, second.thumb(), true); err != nil {
		t.Fatalf("new key: %v", err)
	}
	var revoked int
	_ = f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensor_keys WHERE sensor_id = $1 AND status = 'revoked' AND revoked_reason = 'repaired'`, sensorID).Scan(&revoked)
	if revoked != 1 {
		t.Fatalf("history: %d revoked keys kept", revoked)
	}
}

func TestPairing_ReverseModeAndUniformAnswers_DB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a, b := f.org("org-a"), f.org("org-b")
	exp, err := f.svc.Expect(ctx, a, sensorpairing.ExpectInput{Name: "branch-office"})
	if err != nil || len(exp.Code) != 9 {
		t.Fatalf("expect: %v %+v", err, exp)
	}
	s := newSensor(21)
	f.start(s, exp.Code, "")
	// The sensor's code is the code it started with (one code everywhere).
	if s.resp.UserCode != exp.Code || s.resp.PairingID != exp.ID {
		t.Fatalf("reverse start answer: %+v", s.resp)
	}
	// A code nobody expected gets the same shape of answer (threat 5): a
	// pending request bound to no organization, under a new code; the code
	// it carried finds nothing (threat 36).
	decoy := newSensor(22)
	f.start(decoy, "ZZZZ-ZZZZ", "")
	if decoy.resp.UserCode == "" || decoy.resp.UserCode == "ZZZZ-ZZZZ" || decoy.resp.PairingID == "" || decoy.resp.PairingID == exp.ID {
		t.Fatalf("decoy answer differs: %+v", decoy.resp)
	}
	f.reveal(decoy)
	if f.status(decoy).Status != pairing.StatusPending {
		t.Fatal("decoy status")
	}
	if _, err := f.svc.Lookup(ctx, b, "ZZZZ-ZZZZ"); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("an unexpected code became a code of no organization: %v", err)
	}

	f.reveal(s)
	eid, _ := shared.IDFromString(exp.ID)
	v, err := f.svc.GetExpectation(ctx, a, eid)
	if err != nil || v.SAS != s.sas() {
		t.Fatalf("expectation view: %v %+v", err, v)
	}
	if _, err := f.svc.GetExpectation(ctx, b, eid); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("another org read the expectation: %v", err)
	}
	if _, err := f.approveP(ctx, b, eid, approve(b, exp.Code)); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("another org approved the expectation: %v", err)
	}
	in := approve(a, "")
	in.Name = ""
	if _, err := f.approveP(ctx, a, eid, in); err != nil {
		t.Fatalf("approve expectation: %v", err)
	}
	if st := f.status(s); st.Identity == nil || st.Identity.Name != "branch-office" {
		t.Fatalf("expectation name not used: %+v", st.Identity)
	}
}

func TestPairing_CapsDenyExpiry_DB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.org("org-a")

	// Deny.
	s := newSensor(31)
	f.start(s, "", "")
	f.reveal(s)
	id, _ := shared.IDFromString(s.resp.PairingID)
	if err := f.svc.Deny(ctx, a, id, s.resp.UserCode); err != nil {
		t.Fatal(err)
	}
	if st := f.status(s); st.Status != pairing.StatusDenied {
		t.Fatalf("denied status %q", st.Status)
	}
	if _, err := f.svc.Lookup(ctx, a, s.resp.UserCode); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatal("a denied code is found")
	}

	// Expiry.
	e := newSensor(32)
	f.start(e, "", "")
	f.reveal(e)
	f.now = f.now.Add(pairing.TTL + time.Second)
	if st := f.status(e); st.Status != pairing.StatusExpired {
		t.Fatalf("expired status %q", st.Status)
	}
	eid, _ := shared.IDFromString(e.resp.PairingID)
	if _, err := f.approveP(ctx, a, eid, approve(a, e.resp.UserCode)); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approve expired: %v", err)
	}
	f.now = time.Now()

	// Open-request cap: a pool at its cap refuses a codeless start. The
	// caps are per organization (and one pool for unbound requests), so a
	// zero cap stands for "full" whatever other tests left in the table.
	f.svc.SetMaxOpen(0)
	capped := newSensor(33)
	_, err := f.svc.Start(ctx, sensorpairing.StartInput{Request: pairing.StartRequest{Protocol: pairing.Version,
		PublicKey: pairing.Encode(capped.pub()), Commitment: pairing.Encode(capped.commitment)}, PublicKey: capped.pub()})
	if !errors.Is(err, sensorpairing.ErrCapacity) {
		t.Fatalf("cap: %v", err)
	}
	f.svc.SetMaxOpen(sensorpairing.DefaultMaxOpen)

	// Code guessing locks lookups for the user (threat 4).
	for range sensorpairing.LookupFailureLimit {
		_, _ = f.svc.Lookup(ctx, a, "0000-0000")
	}
	if _, err := f.svc.Lookup(ctx, a, "0000-0001"); !errors.Is(err, sensorpairing.ErrLookupLocked) {
		t.Fatalf("lookup lockout: %v", err)
	}
}

// The view carries the job signer's key set root (research/191 A-1): the
// pairing command passes it as SENSOR_JOB_SIGNING_ROOT, so the sensor checks
// the platform's signer against it. Without a signer, no root.
func TestPairing_ViewCarriesTheJobSigningRoot_DB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.org("org-root")
	exp, err := f.svc.Expect(ctx, a, sensorpairing.ExpectInput{Name: "no-signer"})
	if err != nil || exp.JobSigningRoot != "" {
		t.Fatalf("without a signer: %v %q", err, exp.JobSigningRoot)
	}
	const root = "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	f.svc.SetJobSigningRoot(func(context.Context) string { return root })
	exp, err = f.svc.Expect(ctx, a, sensorpairing.ExpectInput{Name: "with-signer"})
	if err != nil || exp.JobSigningRoot != root {
		t.Fatalf("with a signer: %v %q", err, exp.JobSigningRoot)
	}
}
