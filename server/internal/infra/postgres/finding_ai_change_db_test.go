package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The record of an AI change keeps the assignee and the tags before and after,
// and names only findings of the organization of the change.
func TestAIChangeRecord_AssigneeAndTags(t *testing.T) {
	r := newAssignmentRig(t)
	f := r.finding()
	f.SetTags([]string{"keep", "old"})
	r.create(f)

	change := vulnerability.AIChange{TenantID: r.tenant, UserID: r.minh, GrantID: shared.NewID(),
		CallID: shared.NewID(), Findings: []shared.ID{f.ID()}}
	r.assign(f)
	f.SetTags([]string{"keep", "new"})
	if err := r.repo.Update(vulnerability.WithAIChange(r.ctx, change), f); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := r.db.QueryRowContext(r.ctx, `SELECT concat_ws('|', coalesce(old_assignee_id::text, 'nobody'), new_assignee_id,
		tags_added::text, tags_removed::text, old_status = new_status) FROM mcp_ai_changes WHERE tenant_id = $1 AND finding_id = $2`,
		r.tenant.String(), f.ID().String()).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "nobody|" + r.lan.String() + "|{new}|{old}|t"; got != want {
		t.Errorf("record %s, want %s", got, want)
	}

	// The same call writing the finding again keeps the first values and
	// follows the second: a tag added and then removed is in neither list.
	f.SetTags([]string{"keep", "third"})
	if err := r.repo.Update(vulnerability.WithAIChange(r.ctx, change), f); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(r.ctx, `SELECT concat_ws('|', tags_added::text, tags_removed::text) FROM mcp_ai_changes
		WHERE tenant_id = $1 AND finding_id = $2`, r.tenant.String(), f.ID().String()).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "{third}|{old}"; got != want {
		t.Errorf("tags after the second write %s, want %s", got, want)
	}

	// Another organization's change names the finding: nothing is recorded.
	other := newAssignmentRig(t)
	theirs := other.finding()
	other.create(theirs)
	change.CallID, change.Findings = shared.NewID(), []shared.ID{theirs.ID()}
	other.assign(theirs)
	if err := other.repo.Update(vulnerability.WithAIChange(other.ctx, change), theirs); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := r.db.QueryRowContext(r.ctx, `SELECT count(*) FROM mcp_ai_changes WHERE finding_id = $1`, theirs.ID().String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d records of another organization's finding", n)
	}
}
