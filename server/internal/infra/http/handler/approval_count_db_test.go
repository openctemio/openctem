package handler

// The Approvals number in the menu against real Postgres: it counts what the
// person can decide, by the rules of the decide action.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type assigneeExcluded struct{}

func (assigneeExcluded) GetFindingApprovalSettings(context.Context, string) (*tenantdom.FindingApprovalSettings, error) {
	return &tenantdom.FindingApprovalSettings{Policy: approvalpolicy.Policy{ExcludeAssignee: true}}, nil
}

type soleOwnerIs string

func (s soleOwnerIs) IsSoleActiveOwner(_ context.Context, _ shared.ID, userID string) (bool, error) {
	return userID == string(s), nil
}

func (soleOwnerIs) RecentMemberRemoval(context.Context, shared.ID, time.Duration) (*time.Time, error) {
	return nil, nil
}

type anyCode struct{}

func (anyCode) VerifyFreshTOTP(context.Context, string, string, string) error { return nil }

func TestApprovalsToDecide_DB(t *testing.T) {
	f := newWFDB(t)
	f.vuln.SetApprovalRepository(postgres.NewFindingApprovalRepository(&postgres.DB{DB: f.raw}))
	f.vuln.SetSoloApproval(nil, nil, assigneeExcluded{})

	finding := func() string {
		id := shared.NewID().String()
		f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, severity, message, fingerprint)
			VALUES ($1::uuid, $2, $3, 'manual', 'count', 'low', 'count', $1::text)`, id, f.tenantA, f.assetIn)
		return id
	}
	request := func(by, findingID string, batch any, decideBy time.Time) {
		f.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, justification, status, requested_by, batch_id, decide_by)
			VALUES ($1, $2, $3, 'false_positive', 'reviewed', 'pending', $4, $5, $6)`,
			shared.NewID().String(), f.tenantA, findingID, by, batch, decideBy)
	}
	later := time.Now().Add(24 * time.Hour)
	group := func(by string) {
		id := shared.NewID().String()
		f.exec(`INSERT INTO approval_batches (id, tenant_id, source_type, source_id, requested_status, closure_reason,
				justification, requested_by, tier, risk_class, required_approvals, status, decide_by, member_count)
			VALUES ($1, $2, 'remediation_task', $3, 'false_positive', 'not_applicable', 'reviewed', $4, 'peer', 'standard', 1, 'pending', $5, 2)`,
			id, f.tenantA, shared.NewID().String(), by, later)
		request(by, finding(), id, later)
		request(by, finding(), id, later)
	}

	// The admin's own: they decide neither the single requests nor the group.
	request(f.admin, finding(), nil, later)
	request(f.admin, finding(), nil, later)
	group(f.admin)
	// Somebody else's: two the admin may decide, one on a finding assigned to
	// the admin (the policy excludes the assignee), one past its time.
	request(f.editor, finding(), nil, later)
	request(f.editor, finding(), nil, later)
	mine := finding()
	f.exec(`UPDATE findings SET assigned_to = $1 WHERE id = $2 AND tenant_id = $3`, f.admin, mine, f.tenantA)
	request(f.editor, mine, nil, later)
	request(f.editor, finding(), nil, time.Now().Add(-time.Hour))
	// Somebody else's group: one decision, however many findings.
	group(f.editor)

	ctx := f.as(f.admin, http.MethodGet, "", nil).Context()
	count := func(canApprove bool) int {
		t.Helper()
		n, err := f.vuln.CountApprovalsToDecide(ctx, f.tenantA, f.admin, canApprove)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(true); n != 3 {
		t.Errorf("to decide = %d, want 3 (two requests and one group)", n)
	}
	if n := count(false); n != 0 {
		t.Errorf("without the approve permission = %d, want 0", n)
	}
	// Another organization's requests never count.
	if n, err := f.vuln.CountApprovalsToDecide(ctx, f.tenantB, f.admin, true); err != nil || n != 0 {
		t.Errorf("other organization: %d %v, want 0", n, err)
	}
	// The sole member of an organization approves their own requests, so
	// those wait for them.
	f.vuln.SetSoloApproval(soleOwnerIs(f.admin), anyCode{}, assigneeExcluded{})
	if n := count(true); n != 3+3 {
		t.Errorf("sole owner = %d, want 6 (and their own two requests and one group)", n)
	}
}
