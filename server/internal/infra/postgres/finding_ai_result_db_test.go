package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func (f *labelFixture) comment(ctx context.Context, text, result string, needs ...string) *vulnerability.FindingComment {
	f.t.Helper()
	c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, text)
	if err != nil {
		f.t.Fatal(err)
	}
	if result != "" {
		a, err := vulnerability.NewAIConclusion(result, needs)
		if err != nil {
			f.t.Fatal(err)
		}
		c.SetConclusion(a)
	}
	if err := NewFindingCommentRepository(f.db).Create(ctx, c); err != nil {
		f.t.Fatalf("comment %q: %v", text, err)
	}
	return c
}

func (f *labelFixture) aiCheck() (vulnerability.FindingAICheck, bool) {
	f.t.Helper()
	m, err := (&FindingRepository{db: f.db}).AIChecks(context.Background(), f.tenant, []shared.ID{f.finding})
	if err != nil {
		f.t.Fatal(err)
	}
	c, ok := m[f.finding]
	return c, ok
}

func (f *labelFixture) text(q string, args ...any) string {
	f.t.Helper()
	var s string
	if err := f.db.DB.QueryRowContext(context.Background(), q, args...).Scan(&s); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return s
}

// ended is why the results of the finding ended, oldest first; "-" is current.
func (f *labelFixture) ended() string {
	return f.text(`SELECT COALESCE(string_agg(COALESCE(ended_why, '-'), ' ' ORDER BY created_at, id), '') FROM finding_ai_results WHERE finding_id = $1`, f.finding.String())
}

func TestAICheckResultNeverMovesFinding(t *testing.T) {
	f := newLabelFixture(t)
	// Any comment counts itself on the finding.
	row := `SELECT (to_jsonb(f) - '{comments_count,row_version,updated_at}'::text[])::text FROM findings f WHERE id = $1`
	before := f.text(row, f.finding.String())
	for _, r := range vulnerability.AIResultNames() {
		f.comment(f.assistant(), "checked "+r, r, "other")
	}
	if after := f.text(row, f.finding.String()); after != before {
		t.Errorf("the finding changed:\n%s\n%s", before, after)
	}
	c, ok := f.aiCheck()
	if !ok || c.Result != vulnerability.AIResultFixFails || !c.Current || c.Differs || len(c.Needs) != 1 {
		t.Errorf("newest = %+v, %v", c, ok)
	}
	// A result of nobody is none.
	c2, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, "by a person")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := vulnerability.NewAIConclusion("real", nil)
	c2.SetConclusion(a)
	if err := NewFindingCommentRepository(f.db).Create(context.Background(), c2); err == nil {
		t.Error("a result without an application was stored")
	}
	if n := f.text(`SELECT count(*) FROM finding_comments WHERE content = 'by a person' AND finding_id = $1`, f.finding.String()); n != "0" {
		t.Error("its comment was stored")
	}
	// Another organization reads nothing.
	if m, err := (&FindingRepository{db: f.db}).AIChecks(context.Background(), f.other, []shared.ID{f.finding}); err != nil || len(m) != 0 {
		t.Errorf("another organization reads %v, %v", m, err)
	}
}

const evidenceSQL = `INSERT INTO finding_evidence (tenant_id, finding_id, kind, origin, content, content_sha256, rule_id)
	VALUES ($1, $2, $3, 'detection', '{}', $4, $5)`

func (f *labelFixture) detection(kind, rule string) {
	f.t.Helper()
	f.exec(evidenceSQL, f.tenant.String(), f.finding.String(), kind, shared.NewID().String(), rule)
}

func TestAICheckStaysCurrentOnSameSighting(t *testing.T) {
	f := newLabelFixture(t)
	f.detection("http", "rule-1")
	f.comment(f.assistant(), "checked", "real")
	f.detection("http", "rule-1")
	f.exec(`UPDATE findings SET last_seen_at = now(), updated_at = now(), severity = severity, status = status WHERE id = $1`, f.finding.String())
	f.comment(f.assistant(), "one more thing", "")
	if got := f.ended(); got != "-" {
		t.Errorf("ended: %s, want still current", got)
	}
}

func TestAICheckGoesStale(t *testing.T) {
	id := func(f *labelFixture) string { return f.finding.String() }
	for _, c := range []struct {
		why   string
		setup func(f *labelFixture)
		event func(f *labelFixture)
	}{
		{"severity_changed", nil, func(f *labelFixture) { f.exec(`UPDATE findings SET severity = 'high' WHERE id = $1`, id(f)) }},
		{"evidence_changed", nil, func(f *labelFixture) { f.exec(`UPDATE findings SET snippet = 'x = 2' WHERE id = $1`, id(f)) }},
		{"evidence_changed", func(f *labelFixture) { f.detection("http", "rule-1") }, func(f *labelFixture) { f.detection("http", "rule-2") }},
		{"evidence_changed", func(f *labelFixture) { f.detection("http", "rule-1") }, func(f *labelFixture) { f.detection("code", "rule-1") }},
		{"reopened", func(f *labelFixture) { f.exec(`UPDATE findings SET status = 'false_positive' WHERE id = $1`, id(f)) },
			func(f *labelFixture) { f.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, id(f)) }},
		{"fix_reported", nil, func(f *labelFixture) { f.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, id(f)) }},
		{"person_wrote", nil, func(f *labelFixture) { f.comment(context.Background(), "it is behind a VPN", "") }},
		{"person_wrote", nil, func(f *labelFixture) {
			f.exec(`UPDATE finding_comments SET content = 'other words' WHERE finding_id = $1`, id(f))
		}},
		{"rechecked", func(f *labelFixture) {
			f.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, status, prior_status, template_id, target, deadline_at)
				VALUES (gen_random_uuid(), $1, $2, 'manual', 'pending', 'new', 'tpl', 'https://a.example', now() + interval '1 hour')`, f.tenant.String(), id(f))
		}, func(f *labelFixture) {
			f.exec(`UPDATE finding_retests SET status = 'completed', outcome = 'still_vulnerable', completed_at = now() WHERE finding_id = $1`, id(f))
		}},
	} {
		t.Run(c.why, func(t *testing.T) {
			f := newLabelFixture(t)
			if c.setup != nil {
				c.setup(f)
			}
			f.comment(f.assistant(), "checked", "real")
			if got := f.ended(); got != "-" {
				t.Fatalf("before: %s", got)
			}
			c.event(f)
			if got := f.ended(); got != c.why {
				t.Fatalf("ended: %s, want %s", got, c.why)
			}
			if r, ok := f.aiCheck(); !ok || r.Current || r.Result != vulnerability.AIResultReal {
				t.Errorf("shown as %+v, %v, want an old result", r, ok)
			}
			// A result that ended keeps its first reason.
			f.exec(`UPDATE findings SET severity = 'critical' WHERE id = $1`, id(f))
			if got := f.ended(); got != c.why {
				t.Errorf("the reason became %s", got)
			}
		})
	}
	t.Run("withdrawn", func(t *testing.T) {
		f := newLabelFixture(t)
		f.comment(f.assistant(), "checked", "real")
		f.exec(`DELETE FROM finding_comments WHERE finding_id = $1`, id(f))
		if _, ok := f.aiCheck(); ok || f.ended() != "withdrawn" {
			t.Errorf("a result whose comment is gone: shown %v, ended %s", ok, f.ended())
		}
	})
}

func TestAICheckOutlivesWhatFollows(t *testing.T) {
	f := newLabelFixture(t)
	f.comment(f.assistant(), "checked", "false_positive")
	for _, s := range []string{"confirmed", "in_progress", "false_positive"} {
		f.exec(`UPDATE findings SET status = $2 WHERE id = $1`, f.finding.String(), s)
		if got := f.ended(); got != "-" {
			t.Fatalf("status %s ended the result: %s", s, got)
		}
	}
	// The reason of a judgement does not end what it judges.
	c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, "not right: port 80 redirects")
	if err != nil {
		t.Fatal(err)
	}
	c.SetAboutAIResult(true)
	repo := NewFindingCommentRepository(f.db)
	if err := repo.Create(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if got := f.ended(); got != "-" {
		t.Fatalf("the judgement ended the result: %s", got)
	}
	// The mark is of that comment only, on every connection of the pool.
	for range 5 {
		if v := f.text(`SELECT COALESCE(current_setting('openctem.keeps_ai_results', true), '')`); v == "on" {
			t.Fatal("the mark outlives its transaction")
		}
	}
	f.comment(context.Background(), "another comment of a person", "")
	if got := f.ended(); got != "person_wrote" {
		t.Errorf("any other comment: %s, want person_wrote", got)
	}
}

func TestAICheckOnePerApplication(t *testing.T) {
	f := newLabelFixture(t)
	other := vialabel.With(context.Background(), vialabel.Connected(f.tenant, f.person, "https://other.example/client.json", "Other"))
	renamed := vialabel.With(context.Background(), vialabel.Connected(f.tenant, f.person, "https://assistant.example/client.json", "Desk Assistant 2"))
	f.comment(f.assistant(), "one", "real")
	f.comment(other, "two", "false_positive")
	if c, _ := f.aiCheck(); !c.Differs || !c.Current {
		t.Errorf("two applications disagree: %+v", c)
	}
	f.comment(renamed, "three", "false_positive")
	if got := f.ended(); got != "replaced - -" {
		t.Errorf("after the renamed one: %s, want replaced - -", got)
	}
	if c, _ := f.aiCheck(); c.Differs || c.Result != vulnerability.AIResultFalsePositive {
		t.Errorf("both agree now: %+v", c)
	}

	// A repeated comment is one, also with a result; another result is not.
	repo := NewFindingCommentRepository(f.db)
	once := func(result string, needs ...string) bool {
		c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, "same words")
		if err != nil {
			t.Fatal(err)
		}
		if result != "" {
			a, err := vulnerability.NewAIConclusion(result, needs)
			if err != nil {
				t.Fatal(err)
			}
			c.SetConclusion(a)
		}
		first, err := repo.CreateOnce(f.assistant(), c, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return first == nil
	}
	for i, c := range []struct {
		result string
		needs  []string
		stored bool
	}{
		{"real", nil, true}, {"real", nil, false}, {"", nil, true}, {"", nil, false},
		{"needs_person", []string{"sign_in"}, true}, {"needs_person", []string{"live_test"}, true},
		// The first one has ended since, so this is news.
		{"needs_person", []string{"sign_in"}, true}, {"needs_person", []string{"sign_in"}, false},
	} {
		if got := once(c.result, c.needs...); got != c.stored {
			t.Errorf("%d: %s %v stored = %v, want %v", i, c.result, c.needs, got, c.stored)
		}
	}
	f.exec(`UPDATE findings SET severity = 'critical' WHERE id = $1`, f.finding.String())
	if c, _ := f.aiCheck(); c.Current {
		t.Fatal("the result still holds after the change")
	}
	if !once("needs_person", "sign_in") {
		t.Error("the same words after the change were taken for the old comment")
	}
	if c, _ := f.aiCheck(); !c.Current {
		t.Errorf("checked again: %+v, want a current result", c)
	}
}

// While a fix is reported the question is whether it holds. A result about
// something else, also one stored late, does not answer it.
func TestAICheckOfReportedFix(t *testing.T) {
	f := newLabelFixture(t)
	other := vialabel.With(context.Background(), vialabel.Connected(f.tenant, f.person, "https://other.example/client.json", "Other"))
	f.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, f.finding.String())
	f.comment(f.assistant(), "late", "real")
	if c, ok := f.aiCheck(); !ok || c.Current || c.Differs || c.Result != vulnerability.AIResultReal {
		t.Errorf("a late result = %+v, %v, want one that does not hold", c, ok)
	}
	f.comment(other, "looked at the fix", "fix_fails")
	if c, _ := f.aiCheck(); !c.Current || c.Differs || c.Result != vulnerability.AIResultFixFails {
		t.Errorf("about the fix = %+v, want the only one that holds", c)
	}
	// Work goes on: both are about the finding again.
	f.exec(`UPDATE findings SET status = 'in_progress' WHERE id = $1`, f.finding.String())
	if c, _ := f.aiCheck(); !c.Current || !c.Differs {
		t.Errorf("after the fix was taken back = %+v, want both current", c)
	}
}
