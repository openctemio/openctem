package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A change of tags is in the finding's history and in the audit log with what
// was added and removed and who did it, from the console and from an
// automation. A write that changes nothing leaves no entry, and neither does
// one that is refused.
func TestFindingTagsChangeIsInTheHistory_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.classifyFixture()
	fa := h.findingA
	h.exec(`UPDATE findings SET tags = ARRAY['old','kept'] WHERE id = $1`, fa.String())
	perms := []string{permission.FindingsRead.String(), permission.FindingsWrite.String()}
	set := func(user, id shared.ID, tags ...string) int {
		code, _ := h.doPerms(user, perms, http.MethodPut, "/api/v1/findings/"+id.String()+"/tags", map[string]any{"tags": tags})
		return code
	}
	entries := func(id shared.ID) int {
		return h.countRows(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'metadata_updated' AND changes->>'field' = 'tags'`, id.String())
	}
	type change struct {
		Added, Removed          []string
		AddedCount              int `json:"added_count"`
		RemovedCount            int `json:"removed_count"`
		actor, kind, workflowID string
	}
	last := func() change {
		var c change
		var raw string
		if err := h.db.QueryRowContext(t.Context(), `SELECT changes::text, COALESCE(actor_id::text, ''), actor_type, COALESCE(source_metadata->>'workflow_id', '') FROM finding_activities
			WHERE finding_id = $1 AND changes->>'field' = 'tags' ORDER BY created_at DESC LIMIT 1`, fa.String()).Scan(&raw, &c.actor, &c.kind, &c.workflowID); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	if code := set(h.memberA, fa, "kept", "pci"); code != http.StatusOK {
		t.Fatalf("set tags: %d", code)
	}
	if n := entries(fa); n != 1 {
		t.Fatalf("%d history entries, want 1", n)
	}
	if c := last(); !slices.Equal(c.Added, []string{"pci"}) || !slices.Equal(c.Removed, []string{"old"}) || c.AddedCount != 1 || c.RemovedCount != 1 ||
		c.actor != h.memberA.String() || c.kind != "user" {
		t.Fatalf("%+v", c)
	}
	if n := h.auditCount("finding.tags_changed", fa.String()); n != 1 {
		t.Fatalf("%d audit entries, want 1", n)
	}

	// The same tags in another order are no change.
	if code := set(h.memberA, fa, "pci", "kept"); code != http.StatusOK || entries(fa) != 1 {
		t.Fatalf("the same tags: %d, %d entries", code, entries(fa))
	}
	// A finding outside the person's scope reads as missing and keeps its history.
	if code := set(h.memberA, h.findingB, "mine"); code != http.StatusNotFound || entries(h.findingB) != 0 {
		t.Fatalf("a finding out of scope: %d, %d entries", code, entries(h.findingB))
	}

	workflow := shared.NewID().String()
	if _, err := h.vuln.EditFindingTags(context.Background(), fa.String(), h.tenant.String(), []string{"auto"}, []string{"pci"}, finding.TagsChangedBy{WorkflowID: workflow}); err != nil {
		t.Fatal(err)
	}
	if c := last(); !slices.Equal(c.Added, []string{"auto"}) || !slices.Equal(c.Removed, []string{"pci"}) || c.actor != "" || c.kind != "system" || c.workflowID != workflow {
		t.Fatalf("the automation's entry: %+v", c)
	}
	if n := h.auditCount("finding.tags_changed", fa.String()); n != 2 {
		t.Fatalf("%d audit entries, want 2", n)
	}
	// Another organization's finding is missing for the automation too.
	if _, err := h.vuln.EditFindingTags(context.Background(), fa.String(), shared.NewID().String(), []string{"x"}, nil, finding.TagsChangedBy{WorkflowID: workflow}); err == nil || entries(fa) != 2 {
		t.Fatalf("another organization: %v, %d entries", err, entries(fa))
	}
}
