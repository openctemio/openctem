package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/audit"
	exposureapp "github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fakeApprovalLevels answers each tenant's finding approval settings (the
// zero value, never saved, for a tenant it does not know).
type fakeApprovalLevels map[shared.ID]tenantdom.FindingApprovalSettings

func (f fakeApprovalLevels) GetFindingApprovalSettings(_ context.Context, tenantID string) (*tenantdom.FindingApprovalSettings, error) {
	id, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, err
	}
	s := f[id]
	return &s, nil
}

// withLevels rewires the fixture's gate to follow levels.
func (f *dispositionFixture) withLevels(levels fakeApprovalLevels) {
	log := logger.NewNop()
	gate := exposureapp.NewDispositionGate(postgres.NewExposureDispositionRepository(f.pdb),
		audit.NewAuditService(postgres.NewAuditRepository(f.pdb), log), log)
	gate.SetTOTP(fakeFreshTOTP{good: "246810"})
	gate.SetApprovalLevels(levels)
	f.svc.SetDispositionGate(gate)
	f.creds.SetDispositionGate(gate)
}

// TestExposureDisposition_FollowsApprovalLevels: an organization that never
// saved a level (the default, off) lets one approver set the disposition of
// a high or critical exposure alone, audited High as decided alone with the
// rule and level; a saved "all" or "high_and_above" keeps two people; the
// owner of the exposure's asset never decides alone; another tenant's call
// changes nothing; an approver's own earlier pending request is decided with
// the call.
func TestExposureDisposition_FollowsApprovalLevels(t *testing.T) {
	f := newDispositionFixture(t)
	f.withLevels(fakeApprovalLevels{
		f.b: {FPApproval: tenantdom.FPApprovalAll, AcceptApproval: tenantdom.FPApprovalHighAndAbove},
	})
	f.member(t, f.b, f.u2, "admin")
	f.member(t, f.b, f.owner, "owner")

	// Tenant A never saved a level: one approver decides at once.
	high := f.exposure(t, f.a, "port_open", "high")
	out, err := f.call(f.a, high, f.u1, exposure.StateFalsePositive)
	if err != nil || out.Pending {
		t.Fatalf("default level: %v pending=%v", err, out != nil && out.Pending)
	}
	if s := f.state(t, high); s != "false_positive" {
		t.Fatalf("state %s, want false_positive at once", s)
	}
	if f.audits(t, high, "exposure.disposition_decided_alone") != 1 || f.audits(t, high, "exposure.disposition_requested") != 0 {
		t.Fatal("a decision made alone is not audited as such")
	}
	var rule, policy, sev string
	var alone bool
	if err := f.db.QueryRowContext(context.Background(), `SELECT metadata->>'rule', metadata->>'policy', (metadata->>'decided_alone')::bool, severity
		FROM audit_logs WHERE resource_id = $1 AND action = 'exposure.disposition_decided_alone'`, high.String()).
		Scan(&rule, &policy, &alone, &sev); err != nil {
		t.Fatal(err)
	}
	if rule != "fp_approval" || policy != "off" || !alone || sev != "high" {
		t.Fatalf("audit row: rule=%s policy=%s alone=%v severity=%s", rule, policy, alone, sev)
	}

	// Accepted risk reads the risk acceptance level (also default off).
	critical := f.exposure(t, f.a, "port_open", "critical")
	if out, err := f.call(f.a, critical, f.u2, exposure.StateAccepted); err != nil || out.Pending {
		t.Fatalf("accepted under the default: %v", err)
	}
	if s := f.state(t, critical); s != "accepted" {
		t.Fatalf("state %s, want accepted", s)
	}

	// The owner of the exposure's asset never decides alone.
	assetID := shared.NewID()
	f.exec(t, `INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'disp-asset.example.com', 'domain', 'active')`,
		assetID.String(), f.a.String())
	f.exec(t, `INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, assetID.String(), f.u1.String())
	owned := f.exposure(t, f.a, "port_open", "high")
	f.exec(t, `UPDATE exposure_events SET asset_id = $1 WHERE id = $2`, assetID.String(), owned.String())
	out, err = f.call(f.a, owned, f.u1, exposure.StateFalsePositive)
	if err != nil || !out.Pending {
		t.Fatalf("asset owner: %v pending=%v, want a pending request", err, out != nil && out.Pending)
	}
	// Another approver (not an owner) decides it, under the default, alone.
	if out, err := f.call(f.a, owned, f.u2, exposure.StateFalsePositive); err != nil || out.Pending {
		t.Fatalf("second approver on the owner's request: %v", err)
	}
	if s := f.state(t, owned); s != "false_positive" {
		t.Fatalf("owned state %s", s)
	}

	// Tenant B saved "all" for false positives: two people, as before.
	bHigh := f.exposure(t, f.b, "port_open", "high")
	if out, err := f.call(f.b, bHigh, f.u2, exposure.StateFalsePositive); err != nil || !out.Pending {
		t.Fatalf("saved all: %v, want pending", err)
	}
	if _, err := f.call(f.b, bHigh, f.u2, exposure.StateFalsePositive); !errors.Is(err, exposure.ErrDispositionSelfApproval) {
		t.Fatalf("saved all, own confirm: %v", err)
	}
	// ...and "high_and_above" for accepted risks: a high exposure is serious.
	bCrit := f.exposure(t, f.b, "port_open", "critical")
	if out, err := f.call(f.b, bCrit, f.u2, exposure.StateAccepted); err != nil || !out.Pending {
		t.Fatalf("saved high_and_above: %v, want pending", err)
	}
	if f.audits(t, bHigh, "exposure.disposition_decided_alone") != 0 || f.audits(t, bCrit, "exposure.disposition_decided_alone") != 0 {
		t.Fatal("a saved level was bypassed")
	}

	// Another tenant cannot decide tenant A's exposure.
	aOther := f.exposure(t, f.a, "port_open", "high")
	if _, err := f.call(f.b, aOther, f.u2, exposure.StateFalsePositive); err == nil {
		t.Fatal("tenant B decided tenant A's exposure")
	}
	if s := f.state(t, aOther); s != "active" {
		t.Fatalf("cross-tenant call changed the state: %s", s)
	}

	// No person behind the call: nothing is decided.
	if _, err := f.svc.RequestDisposition(context.Background(), exposureapp.DispositionCall{
		TenantID: f.a.String(), ExposureID: aOther.String(), UserID: shared.ID{}.String(), State: exposure.StateFalsePositive}); err == nil {
		t.Fatal("a call without a person was applied")
	}
	if s := f.state(t, aOther); s != "active" {
		t.Fatalf("a call without a person changed the state: %s", s)
	}

	// A request the approver made under a stricter level is decided with
	// their call once the level is off.
	f.withLevels(fakeApprovalLevels{f.a: {FPApproval: tenantdom.FPApprovalAll}})
	pend := f.exposure(t, f.a, "port_open", "high")
	if out, err := f.call(f.a, pend, f.u1, exposure.StateFalsePositive); err != nil || !out.Pending {
		t.Fatalf("request under all: %v", err)
	}
	f.withLevels(fakeApprovalLevels{f.a: {FPApproval: tenantdom.FPApprovalOff}})
	if out, err := f.call(f.a, pend, f.u1, exposure.StateFalsePositive); err != nil || out.Pending {
		t.Fatalf("own pending request under off: %v", err)
	}
	if s := f.state(t, pend); s != "false_positive" {
		t.Fatalf("pending request state %s", s)
	}
	repo := postgres.NewExposureDispositionRepository(f.pdb)
	if p, err := repo.GetPending(context.Background(), f.a, pend); err != nil || p != nil {
		t.Fatalf("the earlier request still waits: %v %+v", err, p)
	}

	// The leaked-credential route follows the same gate.
	cred := f.exposure(t, f.a, "credential_leaked", "critical")
	f.withLevels(fakeApprovalLevels{})
	if _, err := f.creds.ApplyCredentialDisposition(context.Background(), f.a.String(), cred.String(), f.u1.String(),
		exposure.StateFalsePositive, "rotated", audit.AuditContext{}, exposureapp.SelfApproval{}); err != nil {
		t.Fatalf("credential under the default: %v", err)
	}
	if s := f.state(t, cred); s != "false_positive" {
		t.Fatalf("credential state %s", s)
	}
}
