package retest_test

// Who approves an intrusive retest check follows the organization's scan
// approval (docs/architecture/finding-retest-checks.md, "Approval"): Off
// lets the author approve their own check, On lets the rules decide, Strict
// asks a second person; an unreadable scan approval asks a second person.

import (
	"context"
	"errors"
	"fmt"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	retestapp "github.com/openctemio/openctem/server/internal/app/retest"
	"github.com/openctemio/openctem/server/internal/app/retestcheck"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	checkdom "github.com/openctemio/openctem/server/pkg/domain/retestcheck"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fakeScanApproval applies mode and rules the way the scan approval
// service does (or fails, err set).
type fakeScanApproval struct {
	mode  scangov.Mode
	rules []scangov.Rule
	err   error
	seen  *scangov.Facts
}

func (f fakeScanApproval) Evaluate(_ context.Context, _ shared.ID, facts scangov.Facts, _ string) (scangov.Evaluation, error) {
	if f.seen != nil {
		*f.seen = facts
	}
	if f.err != nil {
		return scangov.Evaluation{}, f.err
	}
	return scangov.Evaluate(f.mode, f.rules, facts), nil
}

const deleteProbe = `id: delete-probe
info:
  name: delete probe
  author: security-team
  severity: high
http:
  - method: DELETE
    path:
      - "{{BaseURL}}/api/items/1"
    matchers:
      - type: status
        status: [204]
`

func TestRetestDB_IntrusiveCheckFollowsScanApproval(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	crownJewelRule := scangov.Rule{ID: "r-crown", Name: "Crown jewels", Enabled: true,
		Conditions:  scangov.Conditions{MinIntensity: "intrusive", CrownJewel: true},
		Requirement: scangov.Requirement{Approvals: 1}}
	other := shared.NewID()

	cases := []struct {
		name        string
		gov         *fakeScanApproval
		crownJewel  bool
		authorAlone bool
	}{
		{name: "not wired: a second person", gov: nil, authorAlone: false},
		{name: "off: the author", gov: &fakeScanApproval{mode: scangov.ModeOff}, authorAlone: true},
		{name: "on, no rule catches it: the author", gov: &fakeScanApproval{mode: scangov.ModeOn, rules: []scangov.Rule{crownJewelRule}}, authorAlone: true},
		{name: "on, a rule catches it: a second person", gov: &fakeScanApproval{mode: scangov.ModeOn, rules: []scangov.Rule{crownJewelRule}}, crownJewel: true, authorAlone: false},
		{name: "on, a monitor rule only: the author", gov: &fakeScanApproval{mode: scangov.ModeOn,
			rules: []scangov.Rule{{ID: "m", Name: "watch", Enabled: true, Monitor: true, Requirement: scangov.Requirement{Approvals: 1}}}}, authorAlone: true},
		{name: "strict: a second person", gov: &fakeScanApproval{mode: scangov.ModeStrict}, authorAlone: false},
		{name: "unreadable: a second person", gov: &fakeScanApproval{err: errors.New("settings unreadable")}, authorAlone: false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			asset := fx.newAsset(fmt.Sprintf("check-%d.example.com", i))
			if tc.crownJewel {
				fx.exec(`UPDATE assets SET is_crown_jewel = true WHERE id = $1`, asset.String())
			}
			checks := fx.checkService()
			var seen scangov.Facts
			if tc.gov != nil {
				g := *tc.gov
				g.seen = &seen
				checks.SetScanApproval(g, postgres.NewAssetRepository(fx.pg))
			}
			svc := fx.serviceWith(toolSensors{"nuclei": true, "templates:nuclei": true})
			svc.SetCheckSource(retestcheck.RetestSource{Svc: checks})
			f := fx.manualFinding(asset)
			user := fx.user
			in := retestapp.RequestInput{TenantID: fx.tenant, FindingID: f, Trigger: retestdom.TriggerManual, RequestedBy: &user}

			view, err := checks.Save(ctx, auditapp.AuditContext{}, fx.tenant, f, fx.user, retestcheck.Input{Kind: checkdom.KindNuclei, Content: deleteProbe})
			if err != nil {
				t.Fatal(err)
			}
			if view.Check.Tier != checkdom.TierT2 {
				t.Fatalf("tier %q", view.Check.Tier)
			}
			// Saving never approves: the check waits for an Approve call.
			if _, err := svc.Request(ctx, in); !errors.Is(err, retestdom.ErrNotEligible) {
				t.Fatalf("an intrusive check ran before anyone approved it: %v", err)
			}
			_, err = checks.Approve(ctx, auditapp.AuditContext{}, fx.tenant, f, fx.user)
			if tc.authorAlone {
				if err != nil {
					t.Fatalf("the author could not approve: %v", err)
				}
			} else {
				if !errors.Is(err, checkdom.ErrAuthorCannotApprove) {
					t.Fatalf("the author approved: %v", err)
				}
				if _, err := checks.Approve(ctx, auditapp.AuditContext{}, fx.tenant, f, other); err != nil {
					t.Fatalf("a second person could not approve: %v", err)
				}
			}
			if _, err := svc.Request(ctx, in); err != nil {
				t.Fatalf("approved intrusive check: %v", err)
			}
			if tc.gov != nil && tc.gov.err == nil {
				if seen.IntensityTier != 2 || len(seen.Tools) != 1 || seen.Tools[0] != "nuclei" || seen.CrownJewel != tc.crownJewel {
					t.Fatalf("facts the rules read: %+v", seen)
				}
			}
		})
	}
}

// SECURITY: under Off the author approves only their own tenant's check;
// another tenant's finding is not found.
func TestRetestDB_IntrusiveCheckApprovalTenantIsolation(t *testing.T) {
	fx := newFixture(t)
	ctx := context.Background()
	checks := fx.checkService()
	checks.SetScanApproval(fakeScanApproval{mode: scangov.ModeOff}, postgres.NewAssetRepository(fx.pg))
	f := fx.manualFinding(fx.asset)
	if _, err := checks.Save(ctx, auditapp.AuditContext{}, fx.tenant, f, fx.user, retestcheck.Input{Kind: checkdom.KindNuclei, Content: deleteProbe}); err != nil {
		t.Fatal(err)
	}
	if _, err := checks.Approve(ctx, auditapp.AuditContext{}, shared.NewID(), f, fx.user); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant approved the check: %v", err)
	}
	v, err := checks.Get(ctx, fx.tenant, f)
	if err != nil || v == nil || v.Check.Approved(v.Digest()) {
		t.Fatalf("the check was approved from another tenant: %v", err)
	}
}
