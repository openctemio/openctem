package postgres

import (
	"context"
	"testing"

	activityapp "github.com/openctemio/openctem/server/internal/app/activity"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	vexapp "github.com/openctemio/openctem/server/internal/app/vex"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A "fixed" statement closes findings on its author's word: it leaves open
// their own fixes when the organization asks for a second person, and closes
// the rest.
func TestVEXFixed_AuthorsOwnFixes_DB(t *testing.T) {
	for level, want := range map[tenantdom.ProofToClose]string{tenantdom.ProofNone: "resolved", tenantdom.ProofEvery: "fix_applied"} {
		t.Run(string(level), func(t *testing.T) { vexOwnFix(t, level, want) })
	}
}

type fixedProof struct{ level tenantdom.ProofToClose }

func (p fixedProof) GetClosureSettings(context.Context, string) (*tenantdom.ClosureSettings, error) {
	return &tenantdom.ClosureSettings{ProofToClose: p.level}, nil
}

func vexOwnFix(t *testing.T, level tenantdom.ProofToClose, want string) {
	f := newVEXFixture(t)
	ctx := context.Background()
	db := &DB{DB: f.db}
	log := logger.NewNop()
	vuln := finding.NewVulnerabilityService(NewVulnerabilityRepository(db), NewFindingRepository(db), log)
	vuln.SetActivityService(activityapp.NewFindingActivityService(NewFindingActivityRepository(db), NewFindingRepository(db), log))
	vuln.SetClosureSettings(fixedProof{level: level})
	claim := func(id shared.ID) {
		t.Helper()
		if _, err := vuln.UpdateFindingStatus(ctx, id.String(), f.tenant.String(), finding.UpdateFindingStatusInput{
			Status: "fix_applied", Resolution: "patched", ActorID: f.user.String(), HasFixApplyPermission: true}); err != nil {
			t.Fatal(err)
		}
	}
	mine := f.finding(f.tenant, f.a1, f.v20, "CVE-2031-7", "sca", "in_progress")
	theirs := f.finding(f.tenant, f.a2, f.v20, "CVE-2031-7", "sca", "in_progress")
	claim(mine)

	svc := vexapp.NewService(NewVEXStatementRepository(db), &vexScope{tenant: f.tenant}, nil, nil)
	svc.SetStatusEffects(vuln)
	if _, _, err := svc.Create(ctx, f.tenant, vexapp.Input{VulnID: "CVE-2031-7", ProductID: f.product, Status: "fixed", CanVerify: true},
		auditapp.AuditContext{TenantID: f.tenant.String(), ActorID: f.user.String()}); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := f.state(mine); st != want {
		t.Errorf("the author's own fix is %s, want %s", st, want)
	}
	if st, _, _ := f.state(theirs); st != "resolved" {
		t.Errorf("a finding they did not claim is %s, want resolved", st)
	}
}
