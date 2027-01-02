package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A finding without a title shows its message in these lists. The message is
// read whole before it is masked, and a finding written by hand never shows it.
func TestListsOfAFindingWithoutTitle_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	ctx := context.Background()
	user := f.user(t)
	// A token across the 300th character: a text cut first would keep its start.
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	long := strings.Repeat("x ", 143) + token

	waiting := f.finding(t, f.host, "nuclei", "", nil)
	closed := f.finding(t, f.host, "nuclei", "", nil)
	written := f.finding(t, f.host, "nuclei", "", nil)
	f.exec(t, `UPDATE findings SET title = NULL, message = $2 WHERE id = $1`, waiting, long)
	f.exec(t, `UPDATE findings SET title = NULL, message = $2, status = 'resolved', resolution = 'auto_fixed',
		resolved_by = NULL, resolved_at = NOW() WHERE id = $1`, closed, long)
	f.exec(t, `UPDATE findings SET title = NULL, source = 'pentest', message = 'written for jane.roe@corp.example' WHERE id = $1`, written)
	f.propose(t, repo, waiting)

	list, err := repo.ListClosureProposals(ctx, f.tenant, nil, pagination.New(1, 50))
	if err != nil || len(list.Data) != 1 {
		t.Fatalf("proposals = %+v, %v", list, err)
	}
	if strings.Contains(list.Data[0].Title, "ghp_") {
		t.Errorf("proposal title shows part of a value: %q", list.Data[0].Title)
	}
	auto, err := repo.ListRecentlyAutoClosed(ctx, f.tenant, nil, pagination.New(1, 50))
	if err != nil || len(auto.Data) != 1 {
		t.Fatalf("auto-closed = %+v, %v", auto, err)
	}
	if strings.Contains(auto.Data[0].Title, "ghp_") {
		t.Errorf("auto-closed title shows part of a value: %q", auto.Data[0].Title)
	}

	batch := shared.NewID()
	f.exec(t, `INSERT INTO approval_batches (id, tenant_id, source_type, source_id, requested_status, closure_reason, justification,
		expires_at, requested_by, tier, risk_class, required_approvals, decide_by, member_count)
		VALUES ($1, $2, 'remediation_task', $3, 'accepted', 'compensating_control', 'j', NOW() + interval '1 day', $4, 'peer', 'low', 1,
		NOW() + interval '1 day', 1)`, batch, f.tenant, shared.NewID(), user)
	f.exec(t, `INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, requested_by, justification, status, version, batch_id)
		VALUES ($1, $2, $3, 'accepted', $4, 'j', 'pending', 1, $5)`, shared.NewID(), f.tenant, written, user, batch)
	members, err := NewFindingApprovalRepository(&DB{DB: f.db}).BatchMembers(ctx, f.tenant, batch)
	if err != nil || len(members) != 1 {
		t.Fatalf("members = %+v, %v", members, err)
	}
	if strings.Contains(members[0].Title, "jane.roe") || members[0].Title == "" {
		t.Errorf("member title = %q, want the name a list shows for a finding written by hand", members[0].Title)
	}
}
