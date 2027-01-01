package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// conclusion is a result as an application sends it; a way of knowing is added
// where the result needs one.
func (f *labelFixture) conclusion(result, knownBy, newEvidence string, needs ...string) *vulnerability.AIConclusion {
	f.t.Helper()
	if knownBy == "" && result != "duplicate" && result != "needs_person" && result != "not_enough_data" {
		knownBy = "response"
	}
	a, err := vulnerability.NewAIConclusion(result, needs, knownBy, newEvidence)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

// say is a comment of an application with a result.
func (f *labelFixture) say(ctx context.Context, text, result, knownBy, newEvidence string, needs ...string) *vulnerability.FindingComment {
	f.t.Helper()
	c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, text)
	if err != nil {
		f.t.Fatal(err)
	}
	c.SetConclusion(f.conclusion(result, knownBy, newEvidence, needs...))
	if err := NewFindingCommentRepository(f.db).Create(ctx, c); err != nil {
		f.t.Fatalf("comment %q: %v", text, err)
	}
	return c
}

// secondApplication is another application of the same person.
func (f *labelFixture) secondApplication() context.Context {
	return vialabel.With(context.Background(), vialabel.Connected(f.tenant, f.person, "https://other.example/client.json", "Other"))
}

func (f *labelFixture) comment(ctx context.Context, text, result string, needs ...string) *vulnerability.FindingComment {
	f.t.Helper()
	c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, text)
	if err != nil {
		f.t.Fatal(err)
	}
	if result != "" {
		c.SetConclusion(f.conclusion(result, "", "", needs...))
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
	if !ok || !c.Current {
		t.Errorf("current = %+v, %v", c, ok)
	}
	if n := f.text(`SELECT count(*) FROM finding_ai_results WHERE finding_id = $1 AND ended_at IS NULL`, f.finding.String()); n != "1" {
		t.Errorf("current results = %s, want 1", n)
	}
	// A result of nobody is none.
	c2, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, "by a person")
	if err != nil {
		t.Fatal(err)
	}
	a := f.conclusion("real", "code", "")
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

// resultOf is the result that came with the comment c.
func (f *labelFixture) resultOf(c *vulnerability.FindingComment) (id, answers string) {
	f.t.Helper()
	p := strings.SplitN(f.text(`SELECT id::text || ' ' || COALESCE(answers_id::text, '') FROM finding_ai_results WHERE comment_id = $1`, c.ID().String()), " ", 2)
	return p[0], p[1]
}

// check is the current result as "result known_by current disputed".
func (f *labelFixture) check() string {
	f.t.Helper()
	c, ok := f.aiCheck()
	if !ok {
		return "none"
	}
	return fmt.Sprintf("%s %s current=%v disputed=%v", c.Result, c.KnownBy, c.Current, c.Disputed)
}

func TestAICheckOneCurrentPerFinding(t *testing.T) {
	f := newLabelFixture(t)
	first := f.say(f.assistant(), "the port answers with that version", "real", "version", "")
	f.say(f.secondApplication(), "cannot reach it", "not_enough_data", "", "", "sign_in")
	if got := f.ended(); got != "- earlier_stays" {
		t.Errorf("ended: %s, want - earlier_stays", got)
	}
	if got := f.check(); got != "real version current=true disputed=false" {
		t.Errorf("current: %s", got)
	}
	e, _ := f.resultOf(first)
	if got := f.text(`SELECT answers_id::text FROM finding_ai_results WHERE finding_id = $1 AND ended_why = 'earlier_stays'`, f.finding.String()); got != e {
		t.Errorf("answers %s, want %s", got, e)
	}
	if n := f.text(`SELECT count(*) FROM finding_comments WHERE finding_id = $1`, f.finding.String()); n != "2" {
		t.Errorf("comments = %s", n)
	}
	// The database holds one current result, whoever writes it.
	if _, err := f.db.ExecContext(context.Background(), `INSERT INTO finding_ai_results (tenant_id, finding_id, source, result, known_by)
		VALUES ($1, $2, 'platform', 'real', 'code')`, f.tenant.String(), f.finding.String()); err == nil {
		t.Error("a second current result was stored")
	}
}

func TestAICheckNewEvidenceReplaces(t *testing.T) {
	f := newLabelFixture(t)
	first := f.say(f.assistant(), "version 2.4.1", "real", "version", "")
	second := f.say(f.secondApplication(), "the package has the patch", "false_positive", "setting", "package_build")
	e, _ := f.resultOf(first)
	n, answers := f.resultOf(second)
	if answers != e {
		t.Errorf("answers %q, want the first", answers)
	}
	if got := f.text(`SELECT id::text FROM finding_ai_results WHERE finding_id = $1 AND ended_at IS NULL`, f.finding.String()); got != n {
		t.Errorf("current is not the second")
	}
	if got := f.ended(); got != "replaced -" {
		t.Errorf("ended: %s", got)
	}
	if got := f.check(); got != "false_positive setting current=true disputed=true" {
		t.Errorf("current: %s", got)
	}
}

func TestAICheckContradictionIsDisputed(t *testing.T) {
	row := `SELECT concat_ws(' ', status, severity, assigned_to::text, priority_class) FROM findings WHERE id = $1`
	for name, c := range map[string]struct{ evidence, ended, current string }{
		"without evidence": {"", "- earlier_stays", "real code current=true disputed=true"},
		"with evidence":    {"test", "replaced -", "false_positive test current=true disputed=true"},
		"misread":          {"misread", "- earlier_stays", "real code current=true disputed=true"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLabelFixture(t)
			before := f.text(row, f.finding.String())
			f.say(f.assistant(), "one", "real", "code", "")
			f.say(f.secondApplication(), "two", "false_positive", "test", c.evidence)
			if got := f.ended(); got != c.ended {
				t.Errorf("ended: %s, want %s", got, c.ended)
			}
			if got := f.check(); got != c.current {
				t.Errorf("current: %s, want %s", got, c.current)
			}
			if after := f.text(row, f.finding.String()); after != before {
				t.Errorf("the finding changed: %s to %s", before, after)
			}
			// A person's judgement ends the dispute.
			f.exec(`UPDATE finding_ai_results SET judged = 'right', judged_by = $2, judged_at = now() WHERE finding_id = $1 AND ended_at IS NULL`,
				f.finding.String(), f.person.String())
			if c, _ := f.aiCheck(); c.Disputed {
				t.Errorf("after the judgement: %+v", c)
			}
			// What a person judged right stays; new evidence against it is a dispute again.
			want := "false_positive"
			if c.current[:4] == "real" {
				want = "real"
			}
			other := "real"
			if want == "real" {
				other = "false_positive"
			}
			f.say(f.secondApplication(), "three", other, "code", "")
			if c, _ := f.aiCheck(); string(c.Result) != want || c.Disputed {
				t.Errorf("without evidence against a judgement: %+v", c)
			}
			f.say(f.secondApplication(), "four", other, "code", "code")
			if c, _ := f.aiCheck(); string(c.Result) != want || !c.Disputed {
				t.Errorf("new evidence against a judgement: %+v", c)
			}
		})
	}
	// So does a person who changes the status.
	f := newLabelFixture(t)
	f.say(f.assistant(), "one", "real", "code", "")
	f.say(f.secondApplication(), "two", "false_positive", "test", "")
	f.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f.finding.String())
	if got := f.check(); got != "real code current=true disputed=false" {
		t.Errorf("after a person set the status: %s", got)
	}
	// And a person who writes on the finding ends the result itself.
	f.comment(context.Background(), "I looked", "")
	if got := f.check(); got != "real code current=false disputed=false" {
		t.Errorf("after a person wrote: %s", got)
	}
}

func TestAICheckUndecidedDoesNotBlock(t *testing.T) {
	f := newLabelFixture(t)
	f.say(f.assistant(), "one", "needs_person", "", "", "sign_in")
	f.say(f.secondApplication(), "two", "real", "version", "")
	if got := f.check(); got != "real version current=true disputed=false" {
		t.Errorf("current: %s", got)
	}
	if got := f.ended(); got != "replaced -" {
		t.Errorf("ended: %s", got)
	}
}

func TestAICheckRepeatedCallIsOneComment(t *testing.T) {
	f := newLabelFixture(t)
	f.say(f.assistant(), "first", "real", "code", "")
	repo := NewFindingCommentRepository(f.db)
	once := func(text, result, knownBy string, needs ...string) (bool, *vulnerability.AIOutcome) {
		c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, text)
		if err != nil {
			t.Fatal(err)
		}
		if result != "" {
			c.SetConclusion(f.conclusion(result, knownBy, "", needs...))
		}
		first, err := repo.CreateOnce(f.secondApplication(), c, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if first != nil {
			return false, first.AIOutcome()
		}
		return true, c.AIOutcome()
	}
	outcome := func(o *vulnerability.AIOutcome) string {
		if o == nil || o.Current == nil {
			return "none"
		}
		return fmt.Sprintf("%s disputed=%v %s %s", o.Kept, o.Disputed, o.Current.Result, o.Current.KnownBy)
	}
	for _, c := range []struct {
		text, result, knownBy string
		needs                 []string
		stored                bool
		want                  string
	}{
		{"agree", "real", "response", nil, true, "same disputed=false real code"},
		{"agree", "real", "response", nil, false, "same disputed=false real code"},
		{"unsure", "not_enough_data", "", []string{"sign_in"}, true, "earlier disputed=false real code"},
		{"unsure", "not_enough_data", "", []string{"sign_in"}, false, "earlier disputed=false real code"},
		// Other needs are other words.
		{"unsure", "not_enough_data", "", []string{"live_test"}, true, "earlier disputed=false real code"},
		{"plain", "", "", nil, true, "none"},
		{"plain", "", "", nil, false, "none"},
		{"no", "false_positive", "code", nil, true, "earlier disputed=true real code"},
		{"no", "false_positive", "code", nil, false, "earlier disputed=true real code"},
		// Known another way: other words.
		{"no", "false_positive", "test", nil, true, "earlier disputed=true real code"},
	} {
		stored, got := once(c.text, c.result, c.knownBy, c.needs...)
		if stored != c.stored || outcome(got) != c.want {
			t.Errorf("%s %s %s: stored %v, %s; want %v, %s", c.text, c.result, c.knownBy, stored, outcome(got), c.stored, c.want)
		}
	}
	// The finding changed: the result the comment answered is over, so the
	// same words are news.
	f.exec(`UPDATE findings SET severity = 'critical' WHERE id = $1`, f.finding.String())
	if stored, got := once("agree", "real", "response"); !stored || outcome(got) != "yours disputed=false real response" {
		t.Errorf("after the change: stored %v, %s", stored, outcome(got))
	}
	if stored, got := once("agree", "real", "response"); stored || outcome(got) != "yours disputed=false real response" {
		t.Errorf("repeated after the change: stored %v, %s", stored, outcome(got))
	}
}

func TestAICheckEndsWhenVersionChanges(t *testing.T) {
	setup := func(t *testing.T) *labelFixture {
		f := newLabelFixture(t)
		f.exec(`UPDATE findings SET tool_name = $2, metadata = '{"version_match":{"version_id":"11111111-1111-1111-1111-111111111111",
			"version":"2.4.1","range":"< 2.5","confirmed_by":[],"gone_at":null,"last_seen_at":"2026-01-01T00:00:00Z"}}' WHERE id = $1`,
			f.finding.String(), softwarematch.ToolName)
		f.say(f.assistant(), "by version", "real", "version", "")
		return f
	}
	f := setup(t)
	f.exec(`UPDATE findings SET metadata = jsonb_set(jsonb_set(metadata, '{version_match,gone_at}', '"2026-02-01T00:00:00Z"'),
		'{version_match,last_seen_at}', '"2026-02-01T00:00:00Z"') WHERE id = $1`, f.finding.String())
	if got := f.ended(); got != "-" {
		t.Errorf("seen again: %s", got)
	}
	seen := seedPackageVersion(context.Background(), t, f.db.DB, "n2-observed", "2.4.9")
	n, err := NewSoftwareMatchRepository(f.db).UpdateObservedVersion(context.Background(), f.tenant, []softwarematch.ObservedVersionRef{{
		FindingID: f.finding, ProductID: shared.NewID(), VersionID: seen, Version: "2.4.9"}})
	if err != nil || n != 1 {
		t.Fatalf("observed version: %d, %v", n, err)
	}
	if got := f.ended(); got != "evidence_changed" {
		t.Errorf("another version: %s", got)
	}
	for field, value := range map[string]string{"range": `"< 3.0"`, "confirmed_by": `["nuclei"]`} {
		f := setup(t)
		f.exec(`UPDATE findings SET metadata = jsonb_set(metadata, ARRAY['version_match', $2], $3::jsonb) WHERE id = $1`, f.finding.String(), field, value)
		if got := f.ended(); got != "evidence_changed" {
			t.Errorf("another %s: %s", field, got)
		}
	}
}

func TestAICheckTwoAtOnce(t *testing.T) {
	f := newLabelFixture(t)
	const n = 8
	errs := make(chan error, n)
	start := make(chan struct{})
	for i := range n {
		result, ctx := "real", f.assistant()
		if i%2 == 1 {
			result, ctx = "false_positive", f.secondApplication()
		}
		c, err := vulnerability.NewFindingComment(f.tenant, f.finding, f.person, fmt.Sprintf("check %d", i))
		if err != nil {
			t.Fatal(err)
		}
		c.SetConclusion(f.conclusion(result, "code", "test"))
		go func() {
			<-start
			errs <- NewFindingCommentRepository(f.db).Create(ctx, c)
		}()
	}
	close(start)
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if got := f.text(`SELECT concat(count(*), ' ', count(*) FILTER (WHERE ended_at IS NULL)) FROM finding_ai_results WHERE finding_id = $1`,
		f.finding.String()); got != fmt.Sprintf("%d 1", n) {
		t.Errorf("results and current = %s", got)
	}
}

// A result that never stood is not shown when the one it answered ends.
func TestAICheckNeverShowsOneThatDidNotStand(t *testing.T) {
	f := newLabelFixture(t)
	f.say(f.assistant(), "one", "real", "code", "")
	f.say(f.secondApplication(), "two", "false_positive", "test", "")
	f.say(f.secondApplication(), "three", "real", "response", "")
	f.exec(`UPDATE findings SET snippet = 'x = 2' WHERE id = $1`, f.finding.String())
	if got := f.check(); got != "real code current=false disputed=false" {
		t.Errorf("after the change: %s", got)
	}
}

// While a fix is reported the question is whether it holds. A result about
// something else, also one stored late, does not answer it.
func TestAICheckOfReportedFix(t *testing.T) {
	f := newLabelFixture(t)
	f.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, f.finding.String())
	f.comment(f.assistant(), "late", "real")
	if c, ok := f.aiCheck(); !ok || c.Current || c.Disputed || c.Result != vulnerability.AIResultReal {
		t.Errorf("a late result = %+v, %v, want one that does not hold", c, ok)
	}
	f.comment(f.secondApplication(), "looked at the fix", "fix_holds")
	if got := f.check(); got != "fix_holds response current=true disputed=false" {
		t.Errorf("about the fix: %s", got)
	}
	// A late word does not take the place of one about the fix, even with evidence.
	f.say(f.assistant(), "late again", "real", "code", "code")
	if got := f.check(); got != "fix_holds response current=true disputed=true" {
		t.Errorf("a late word against it: %s", got)
	}
}
