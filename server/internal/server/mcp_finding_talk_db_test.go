package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Comments and history leave under the conditions of the evidence, and only
// from findings the person may open.
func TestMCP_CommentsAndHistoryOfAFindingForAConnectedApplication(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	const secret = "Zx81kQpLmn27vRt5"
	for id, tenant := range map[string]string{r.findingIn: r.tenantA.String(), r.findingOut: r.tenantA.String(), r.findingB: r.tenantB.String()} {
		author := r.userA.String()
		if tenant == r.tenantB.String() {
			author = r.userB.String()
		}
		r.exec(`UPDATE findings SET source = 'dast' WHERE id = $1`, id)
		r.exec(`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, 'Rechecked with jane.doe@example.com, password=`+secret+`')`, tenant, id, author)
		r.exec(`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content, is_internal) VALUES ($1, $2, $3, 'Only for us', true)`, tenant, id, author)
		r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes)
			VALUES ($1, $2, 'status_changed', 'user', $3, '{"old_status":"new","new_status":"confirmed","reason":"typed by a person"}')`, tenant, id, author)
		r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, changes) VALUES ($1, $2, 'tracker_comment', 'integration', '{"content":"from the tracker"}')`, tenant, id)
	}
	get := func(id string) string {
		_, body := r.appCall(p, "get_finding", map[string]any{"finding_id": id, "include": []string{"comments", "history"}})
		return toolText(t, body)
	}
	if out := get(r.findingIn); strings.Contains(out, "Rechecked") || strings.Contains(out, "status_changed") || !strings.Contains(out, `{"part":"history","reason":"off"}`) {
		t.Errorf("switch off: %.900s", out)
	}
	r.allowDetails(r.tenantA, p)
	out := get(r.findingIn)
	for _, want := range []string{"Rechecked with", `"by":"person 1"`, `"from":"new"`, `"to":"confirmed"`, `{"part":"comments","reason":"internal"}`} {
		if !strings.Contains(out, want) {
			t.Errorf("get_finding lacks %s: %.2500s", want, out)
		}
	}
	for _, never := range []string{secret, "jane.doe", "Only for us", "typed by a person", "from the tracker", r.userA.String()} {
		if strings.Contains(out, never) {
			t.Errorf("get_finding sends %s: %.2500s", never, out)
		}
	}
	for name, id := range map[string]string{"another organization": r.findingB, "outside their assets": r.findingOut, "a campaign they are not in": r.foreignPentest()} {
		if out := get(id); !strings.Contains(out, "not_found") || strings.Contains(out, "Rechecked") {
			t.Errorf("%s: %.600s", name, out)
		}
	}
}

// One read gives each finding its own newest rows, and nothing of another
// organization.
func TestNewestCommentsAndSteps_OfASet(t *testing.T) {
	r := newMCPPermRig(t)
	ctx := context.Background()
	for i := range 25 {
		r.exec(`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content, created_at) VALUES ($1, $2, $3, $4, now() + $5 * interval '1 minute')`,
			r.tenantA.String(), r.findingIn, r.userA.String(), fmt.Sprintf("in %02d", i), i)
		r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, changes, created_at) VALUES ($1, $2, 'reopened', 'scanner', NULL, now() + $3 * interval '1 minute')`,
			r.tenantA.String(), r.findingIn, i)
	}
	r.exec(`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, 'out')`, r.tenantA.String(), r.findingOut, r.userA.String())
	r.exec(`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, 'other')`, r.tenantB.String(), r.findingB, r.userB.String())
	in, outside, other := shared.MustIDFromString(r.findingIn), shared.MustIDFromString(r.findingOut), shared.MustIDFromString(r.findingB)
	ids := []shared.ID{in, outside, other}
	db := &postgres.DB{DB: r.db}
	comments, err := postgres.NewFindingCommentRepository(db).NewestComments(ctx, r.tenantA, ids, 20)
	if err != nil {
		t.Fatal(err)
	}
	c := comments[in]
	if len(comments) != 2 || c.Total != 25 || len(c.Notes) != 20 || c.Notes[0].Content != "in 05" || c.Notes[19].Content != "in 24" || len(comments[outside].Notes) != 1 {
		t.Errorf("comments: %+v", comments)
	}
	steps, err := postgres.NewFindingActivityRepository(db).NewestSteps(ctx, r.tenantA, ids, []vulnerability.ActivityType{vulnerability.ActivityReopened}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if s := steps[in]; len(steps) != 1 || s.Total != 25 || len(s.Steps) != 20 || !s.Steps[0].CreatedAt.Before(s.Steps[19].CreatedAt) {
		t.Errorf("steps: %+v", steps)
	}
}
