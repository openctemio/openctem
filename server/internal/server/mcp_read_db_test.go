package server

// Saved views and changes for a connected application, over the real endpoint
// (docs/specs/agent-read.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// saveView saves a view of the Findings page as the person, in the console.
func (r *mcpPermRig) saveView(p mcpPerson, name, query string) string {
	r.t.Helper()
	code, body := r.call(p.web, http.MethodPost, "/api/v1/views", map[string]any{"page": "findings", "name": name, "query": query})
	var v struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil || code/100 != 2 || v.ID == "" {
		r.t.Fatalf("save view: %d %s", code, body)
	}
	return v.ID
}

// idsIn are the ids of the rows at a path of an answer, sorted.
func idsIn(t *testing.T, raw string, path ...string) []string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("%v: %.600s", err, raw)
	}
	for _, k := range path {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	rows, ok := v.([]any)
	if !ok {
		t.Fatalf("no list at %v: %.900s", path, raw)
	}
	var out []string
	for _, row := range rows {
		m, _ := row.(map[string]any)
		id, _ := m["id"].(string)
		if id == "" {
			id, _ = m["finding_id"].(string)
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func TestMCP_ASavedViewGivesWhatThePageGives(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	other := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	critical, closed, low := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET severity = 'critical' WHERE id = ANY($1::uuid[])`, "{"+critical+","+closed+","+r.findingOut+","+r.findingB+"}")
	r.exec(`UPDATE findings SET severity = 'low' WHERE id = $1`, low)
	r.exec(`UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, closed)
	mine := r.saveView(p, "Critical ones", "severity=critical")
	theirs := r.saveView(other, "Private to me", "severity=critical")

	list := r.answer(p, "list_saved_views", map[string]any{})
	if got := idsIn(t, list, "untrusted_data", "views"); !slices.Equal(got, []string{mine}) || strings.Contains(list, "Private to me") {
		t.Errorf("views: %s", list)
	}
	page := func(query string) []string {
		code, body := r.call(p.web, http.MethodGet, "/api/v1/findings?per_page=100&"+query, nil)
		if code != http.StatusOK {
			t.Fatalf("page: %d %.400s", code, body)
		}
		return idsIn(t, body, "data")
	}
	for name, tc := range map[string]struct {
		args  map[string]any
		query string
	}{
		"by id":              {map[string]any{"view": mine}, "view=" + mine},
		"by name":            {map[string]any{"view": "critical ONES"}, "view=" + mine},
		"a field replaced":   {map[string]any{"view": mine, "severity": "low"}, "view=" + mine + "&severity=low"},
		"a field added":      {map[string]any{"view": mine, "status": "resolved"}, "view=" + mine + "&status=resolved"},
		"the search narrows": {map[string]any{"view": mine, "filter": "status:resolved"}, "view=" + mine + "&status=resolved"},
	} {
		tc.args["limit"] = 100
		out := r.answer(p, "list_findings", tc.args)
		got, want := idsIn(t, out, "untrusted_data", "findings"), page(tc.query)
		if !slices.Equal(got, want) || len(got) == 0 {
			t.Errorf("%s: tool %v, page %v", name, got, want)
		}
		if strings.Contains(out, r.findingOut) || strings.Contains(out, r.findingB) {
			t.Errorf("%s: a finding the person may not open: %.900s", name, out)
		}
	}
	// A view of somebody else and one that does not exist are the same.
	unseen, missing := r.answer(p, "list_findings", map[string]any{"view": theirs}), r.answer(p, "list_findings", map[string]any{"view": r.uid()})
	if unseen != missing || !strings.Contains(unseen, "no saved view") {
		t.Errorf("somebody else's: %s\nmissing: %s", unseen, missing)
	}
}

// happened stores a step of the history at a time.
func (r *mcpPermRig) happened(tenant shared.ID, finding, kind string, ago time.Duration, changes map[string]any) {
	r.t.Helper()
	b, err := json.Marshal(changes)
	if err != nil {
		r.t.Fatal(err)
	}
	r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, changes, created_at)
		VALUES ($1, $2, $3, 'system', $4::jsonb, $5)`, tenant.String(), finding, kind, string(b), time.Now().Add(-ago))
}

func TestMCP_MyWorkTellsWhatChanged(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	mine, quiet, commented, theirs := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	pentest := r.foreignPentest()
	r.exec(`UPDATE findings SET source = 'dast' WHERE id = ANY($1::uuid[])`, "{"+mine+","+quiet+","+commented+"}")
	// All but one are assigned to the person; two of them they may not open.
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = ANY($1::uuid[])`, "{"+strings.Join([]string{mine, quiet, commented, r.findingOut, pentest}, ",")+"}", p.id.String())
	hour := time.Hour
	for _, id := range []string{mine, theirs, r.findingOut, pentest} {
		r.happened(r.tenantA, id, "status_changed", 3*hour, map[string]any{"reason": "typed by a person"})
	}
	r.happened(r.tenantB, r.findingB, "status_changed", 3*hour, map[string]any{})
	r.happened(r.tenantA, mine, "severity_changed", 2*hour, map[string]any{})
	r.happened(r.tenantA, quiet, "metadata_updated", 2*hour, map[string]any{"note": "a kind that is not told"})
	comment := func(internal bool, ago time.Duration) {
		id := r.uid()
		r.exec(`INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content, is_internal) VALUES ($1, $2, $3, $4, 'words of a comment', $5)`,
			id, r.tenantA.String(), commented, r.userA.String(), internal)
		r.happened(r.tenantA, commented, "comment_added", ago, map[string]any{"comment_id": id, "content": "words of a comment"})
	}
	comment(true, hour)

	changes := func(args map[string]any) (ids []string, out string, cursor string) {
		out = r.answer(p, "my_work", args)
		var m struct {
			Cursor string `json:"changes_cursor"`
		}
		if err := json.Unmarshal([]byte(out), &m); err != nil || m.Cursor == "" {
			t.Fatalf("no cursor: %.900s", out)
		}
		return idsIn(t, out, "untrusted_data", "changes"), out, m.Cursor
	}
	got, out, cursor := changes(map[string]any{})
	if !slices.Equal(got, []string{mine}) {
		t.Errorf("changed %v, want %s only: %.1500s", got, mine, out)
	}
	for _, never := range []string{theirs, r.findingOut, r.findingB, pentest, "typed by a person", "words of a comment", "comment_added", `"what"`} {
		if strings.Contains(out, never) {
			t.Errorf("my_work shows %s: %.1500s", never, out)
		}
	}
	// Nothing new after the cursor; then a comment everybody may read.
	if got, out, _ := changes(map[string]any{"changes_after": cursor}); len(got) != 0 {
		t.Errorf("told twice: %.900s", out)
	}
	comment(false, 30*time.Minute)
	if got, out, _ := changes(map[string]any{"changes_after": cursor}); !slices.Equal(got, []string{commented}) || strings.Contains(out, "words of a comment") {
		t.Errorf("a new comment: %v %.900s", got, out)
	}
	// What happened is history: it comes with the details of findings.
	r.allowDetails(r.tenantA, p)
	if _, out, _ := changes(map[string]any{}); !strings.Contains(out, `"what":["status_changed","severity_changed"]`) || !strings.Contains(out, `"what":["comment_added"]`) ||
		strings.Contains(out, "typed by a person") {
		t.Errorf("with details: %.1500s", out)
	}
}

// Reading page by page misses nothing and repeats nothing, also where many
// changes have the same time and where a page holds nothing of the person.
func TestMCP_ChangesPageByPage(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	mine, theirs := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, mine, p.id.String())
	start := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	add := func(finding string, n int, at time.Time) {
		r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, created_at)
			SELECT $1::uuid, $2::uuid, 'status_changed', 'system', $4::timestamptz FROM generate_series(1, $3::int)`, r.tenantA.String(), finding, n, at)
	}
	add(mine, 7, start)
	add(theirs, 25, start.Add(time.Minute))
	add(mine, 4, start.Add(2*time.Minute))

	q := vulnerability.ChangesQuery{TenantID: r.tenantA, UserID: p.id, After: vulnerability.ChangePlace{At: start}, Before: time.Now(),
		Types: []vulnerability.ActivityType{vulnerability.ActivityStatusChanged}, Scan: 10, Limit: 3}
	repo := postgres.NewFindingActivityRepository(&postgres.DB{DB: r.db})
	seen := map[shared.ID]bool{}
	for page := 0; ; page++ {
		got, err := repo.ChangesSince(context.Background(), q)
		if err != nil || page > 20 {
			t.Fatalf("page %d: %v", page, err)
		}
		if len(got.Changes) > q.Limit {
			t.Errorf("%d changes in one page", len(got.Changes))
		}
		for _, c := range got.Changes {
			if seen[c.ID] || c.FindingID.String() != mine {
				t.Errorf("page %d: %+v, repeated %v", page, c, seen[c.ID])
			}
			seen[c.ID] = true
		}
		if !got.More {
			break
		}
		if got.End == q.After {
			t.Fatal("the cursor does not move")
		}
		q.After = got.End
	}
	if len(seen) != 11 {
		t.Errorf("%d of 11 changes", len(seen))
	}
}

// The cost has an end: in an organization with many changes one call looks
// through no more than its scan.
func TestMCP_ChangesLookThroughNoMoreThanTheirScan(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, r.findingIn, p.id.String())
	r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, created_at)
		SELECT $1::uuid, $2::uuid, 'status_changed', 'system', now() - interval '1 day' + n * interval '1 millisecond' FROM generate_series(1, 200000) n`, r.tenantA.String(), r.findingIn)
	r.exec(`ANALYZE finding_activities`)
	begin := time.Now()
	got, err := postgres.NewFindingActivityRepository(&postgres.DB{DB: r.db}).ChangesSince(context.Background(), vulnerability.ChangesQuery{
		TenantID: r.tenantA, UserID: p.id, After: vulnerability.ChangePlace{At: time.Now().Add(-48 * time.Hour)}, Before: time.Now(),
		Types: []vulnerability.ActivityType{vulnerability.ActivityStatusChanged}, Scan: 20000, Limit: 500})
	took := time.Since(begin)
	if err != nil || len(got.Changes) != 500 || !got.More {
		t.Fatalf("%d changes, more %v: %v", len(got.Changes), got.More, err)
	}
	t.Logf("500 of 200000 in %s", took)
	if took > 3*time.Second {
		t.Errorf("one read took %s", took)
	}
}
