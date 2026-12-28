package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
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
	for _, want := range []string{"Rechecked with", `"by":"person 1"`, `"from":"new"`, `"to":"confirmed"`} {
		if !strings.Contains(out, want) {
			t.Errorf("get_finding lacks %s: %.2500s", want, out)
		}
	}
	for _, never := range []string{secret, "jane.doe", "Only for us", "typed by a person", "from the tracker", r.userA.String(), "internal", `"part":"comments"`} {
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
	comments, err := postgres.NewFindingCommentRepository(db).NewestComments(ctx, r.tenantA, ids, shared.ID{}, 20)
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

// A comment an application writes is for the organization only. The same
// connection reads its own back; nobody else, and nobody is told of it.
func TestMCP_AConnectionReadsBackItsOwnCommentsOnly(t *testing.T) {
	r := newMCPRequestRig(t)
	ctx := context.Background()
	first := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	second := first // the same person, another connection
	second.app = r.connect(r.tenantA, first.id, mcpoauth.ScopeFindingsRead)
	another := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	r.exec(`UPDATE findings SET source = 'dast' WHERE id = $1`, r.findingIn)
	r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, r.tenantA.String(), r.campaign, first.id.String())
	r.switchDetails(r.tenantA, time.Now())
	r.allowDetails(r.tenantA, first)
	r.exec(`UPDATE mcp_oauth_grants SET finding_details = (SELECT max(finding_details) FROM mcp_oauth_grants WHERE user_id = $1) WHERE user_id = $2`, first.id.String(), another.id.String())

	get := func(p mcpPerson, id string) string {
		t.Helper()
		_, body := r.appCall(p, "get_finding", map[string]any{"finding_id": id, "include": []string{"comments"}})
		return toolText(t, body)
	}
	nothing := func(when string, p mcpPerson) {
		t.Helper()
		if out := get(p, r.findingIn); strings.Contains(out, "note of") || !strings.Contains(out, `"left_out":[{"part":"comments","reason":"none"}]`) {
			t.Errorf("%s: %.900s", when, out)
		}
	}
	grant := func(p mcpPerson) (id shared.ID) {
		t.Helper()
		var raw string
		if err := r.db.QueryRowContext(ctx, `SELECT grant_id FROM mcp_oauth_tokens WHERE token_hash = $1`, crypto.HashTokenPeppered(p.app, r.cfg.Encryption.Key)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return shared.MustIDFromString(raw)
	}
	note := func(p mcpPerson, finding, text string, connection shared.ID) string {
		t.Helper()
		c, err := r.services.Vulnerability.AddFindingCommentWithInput(ctx, findingapp.AddFindingCommentInput{TenantID: r.tenantA.String(), FindingID: finding,
			AuthorID: p.id.String(), ActingUserID: p.id.String(), Content: text, IsInternal: true, ConnectionID: connection})
		if err != nil {
			t.Fatal(err)
		}
		return c.ID().String()
	}
	note(first, r.findingIn, "note of the person", shared.ID{})
	for name, p := range map[string]mcpPerson{"first": first, "second": second, "another": another} {
		nothing("before any application wrote, "+name, p)
	}
	own := note(first, r.findingIn, "note of the first connection", grant(first))
	note(first, r.pentest, "note of a pentest", grant(first))
	out := get(first, r.findingIn)
	if !strings.Contains(out, "note of the first connection") || !strings.Contains(out, `"own":true`) || strings.Contains(out, "note of the person") || strings.Contains(out, "left_out") {
		t.Errorf("its own: %.900s", out)
	}
	nothing("another connection of the same person", second)
	nothing("the application of another person", another)
	if out := get(first, r.pentest); strings.Contains(out, "note of") || strings.Contains(out, `"reason":"none"`) {
		t.Errorf("pentest finding: %.900s", out)
	}

	// A person changed the text: it is not the application's own any more.
	comments := postgres.NewFindingCommentRepository(&postgres.DB{DB: r.db})
	c, err := comments.GetByTenantAndID(ctx, r.tenantA, shared.MustIDFromString(own))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateContent("note of the person, changed"); err != nil {
		t.Fatal(err)
	}
	if err := comments.Update(ctx, c); err != nil {
		t.Fatal(err)
	}
	nothing("a person changed it", first)
}
