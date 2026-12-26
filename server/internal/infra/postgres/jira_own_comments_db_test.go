package postgres

import (
	"strings"
	"testing"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func TestJiraOwnComments_MatchedOnceAndByConnection_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	mine := appjira.OwnComment{TenantID: h.tenantA, IntegrationID: h.jiraA, IssueKey: "SEC-7", TextHash: strings.Repeat("a", 64)}
	other := mine
	other.TextHash = strings.Repeat("b", 64)
	record := func(c appjira.OwnComment) shared.ID {
		t.Helper()
		id, err := h.repo.RecordComment(h.ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	want := func(what string, c appjira.OwnComment, id string, byText, own, same bool) {
		t.Helper()
		got, err := h.repo.MatchComment(h.ctx, c, id, byText)
		if err != nil || got.Own != own || got.SameText != same {
			t.Fatalf("%s: %+v %v, want own %v, same text %v", what, got, err, own, same)
		}
	}

	rec := record(mine)
	want("not by text", mine, "1", false, false, false)
	for name, c := range map[string]appjira.OwnComment{
		"another organization": {TenantID: h.tenantB, IntegrationID: h.jiraB, IssueKey: mine.IssueKey, TextHash: mine.TextHash},
		"another connection":   {TenantID: h.tenantA, IntegrationID: h.jiraB, IssueKey: mine.IssueKey, TextHash: mine.TextHash},
		"another ticket":       {TenantID: h.tenantA, IntegrationID: h.jiraA, IssueKey: "SEC-9", TextHash: mine.TextHash},
		"another text":         other,
	} {
		want(name, c, "1", true, false, false)
	}
	want("by text", mine, "1", true, true, true)
	want("the same comment again", mine, "1", false, true, true)
	want("the same text a second time", mine, "2", true, false, false)
	want("after an edit", other, "1", true, true, false)
	if err := h.repo.ConfirmComment(h.ctx, h.tenantA, rec, "1"); err != nil {
		t.Fatal(err)
	}
	want("confirmed after the match", mine, "1", false, true, true)

	// Another organization cannot complete or remove a record.
	open := record(mine)
	if err := h.repo.ConfirmComment(h.ctx, h.tenantB, open, "3"); err != nil {
		t.Fatal(err)
	}
	if err := h.repo.DropComment(h.ctx, h.tenantB, open); err != nil {
		t.Fatal(err)
	}
	want("completed by another organization", mine, "3", false, false, false)
	if err := h.repo.DropComment(h.ctx, h.tenantA, open); err != nil {
		t.Fatal(err)
	}
	want("refused", mine, "3", true, false, false)

	// Only a record without an id ends with time: comments are read again
	// whenever their ticket changes.
	record(mine)
	h.exec(`UPDATE jira_own_comments SET created_at = now() - interval '40 days'`)
	if _, err := h.repo.Purge(h.ctx); err != nil {
		t.Fatal(err)
	}
	want("an old open record", mine, "4", true, false, false)
	want("an old known comment", mine, "1", false, true, true)
}

// Copies of our check comments from before they were recognized are not
// listed or counted, and stay stored; everything a person wrote is listed.
func TestFindingTimeline_OurCheckCommentsAreShownOnce_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	var fid string
	if err := h.db.QueryRowContext(h.ctx, `SELECT id FROM findings WHERE tenant_id = $1`, h.tenantA.String()).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	finding, _ := shared.IDFromString(fid)
	repo := NewFindingActivityRepository(h.db)
	add := func(typ vulnerability.ActivityType, content string, edited bool) {
		t.Helper()
		a, err := vulnerability.NewFindingActivity(h.tenantA, finding, typ, nil, vulnerability.ActorTypeIntegration,
			map[string]any{"content": content, "provider": "jira", "edited": edited}, vulnerability.SourceWebhook, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Create(h.ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	end := "\r\n\r\nObserved by OpenCTEM (retest) at 2026-12-20T09:01:00Z."
	ours := []string{
		"Fixed: \"Outdated TLS\" is no longer detected" + end,
		"Fixed: \"Outdated TLS\" is no longer detected\n\nNo match on port 443." + end,
		"Verified fix regressed: \"A \"quoted\" title\" was fixed and verified, and is detected again" + end,
		"Fix did not hold: \"x\" is still detected" + strings.Replace(end, "retest", "scan", 1),
		// As Jira returns our escapes.
		`Regression: "SQL \- login" was detected again and reopened` + "\n\n" + `Observed by OpenCTEM (scan) at 2026\-12\-20T09:01:00Z.`,
	}
	kept := []string{
		"Patched on Tuesday.",
		"> " + ours[0],
		ours[0] + " I doubt it.",
		"Fixed: \"Outdated TLS\" is no longer detected",
	}
	for _, c := range append(append([]string{}, ours...), kept...) {
		add(vulnerability.ActivityTrackerComment, c, false)
	}
	add(vulnerability.ActivityTrackerComment, ours[0], true)        // somebody edited it
	add(vulnerability.ActivityTrackerStatusChanged, ours[0], false) // another kind of entry

	res, err := repo.ListByFinding(h.ctx, finding, h.tenantA, vulnerability.FindingActivityFilter{}, pagination.New(1, 50))
	if err != nil {
		t.Fatal(err)
	}
	want := int64(len(kept) + 2)
	if res.Total != want || int64(len(res.Data)) != want {
		got := []any{}
		for _, a := range res.Data {
			got = append(got, a.Changes()["content"])
		}
		t.Fatalf("listed %d of %d, want %d: %q", len(res.Data), res.Total, want, got)
	}
	if n, err := repo.CountByFinding(h.ctx, finding, h.tenantA, vulnerability.FindingActivityFilter{}); err != nil || n != want {
		t.Fatalf("count = %d %v, want %d", n, err, want)
	}
	var stored int
	if err := h.db.QueryRowContext(h.ctx, `SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'tracker_comment'`, fid).Scan(&stored); err != nil || stored != len(ours)+len(kept)+1 {
		t.Fatalf("stored = %d %v: nothing may be deleted", stored, err)
	}
}
