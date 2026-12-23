package integration

// A decision on a code finding and the line it was made on
// (docs/architecture/deduplication.md, "Decisions and results without code"):
// a result that may be another problem never takes the decision over.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type lineScans struct {
	*v2Rig
	tn   v2Tenant
	opts ingest.Options
}

func newLineScans(t *testing.T) *lineScans {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	return &lineScans{v2Rig: r, tn: r.newTenant("semgrep")}
}

// evalLine is a result of one rule in one file; code "" is a report without it.
func evalLine(line int, code string) ctis.Finding {
	return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "Eval", RuleID: "py.eval", Severity: ctis.SeverityHigh, AssetRef: "repo",
		Location: &ctis.FindingLocation{Path: "app/run.py", StartLine: line, EndLine: line, Snippet: code}}
}

func (s *lineScans) whole(fs ...ctis.Finding) *ctis.Report {
	r := s.tn.segment("semgrep", true)
	r.Metadata.GeneratedAt = time.Now().UTC()
	r.Findings = fs
	return r
}

func (s *lineScans) agent() *sensor.Sensor {
	return &sensor.Sensor{ID: s.tn.sensor, TenantID: &s.tn.tenant, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
}

// collector may ask about every finding of the organization.
func (s *lineScans) collector() *sensor.Sensor {
	c := *s.agent()
	c.Type = sensor.SensorTypeCollector
	return &c
}

func (s *lineScans) ingest(r *ctis.Report) {
	s.t.Helper()
	out, err := s.svc.Ingest(context.Background(), s.agent(), ingest.Input{Report: r, Options: s.opts})
	if err != nil || len(out.Errors) > 0 {
		s.t.Fatalf("ingest: %v %v", err, out)
	}
}

func (s *lineScans) decide() {
	s.t.Helper()
	if _, err := s.db.Exec(`UPDATE findings SET status = 'false_positive', resolution = 'false_positive', closure_reason = 'detection_error'
		WHERE tenant_id = $1 AND start_line = 10`, s.tn.tenant.String()); err != nil {
		s.t.Fatal(err)
	}
}

func (s *lineScans) text(q string, args ...any) string {
	s.t.Helper()
	var v string
	if err := s.db.QueryRow(q, append([]any{s.tn.tenant.String()}, args...)...).Scan(&v); err != nil {
		s.t.Fatalf("%v: %s", err, q)
	}
	return v
}

// want checks how many findings are stored and which lines the decided and
// the undecided ones are on.
func (s *lineScans) want(when string, all int, decided string) {
	s.t.Helper()
	got := s.text(`SELECT count(*) || ' stored, decided at ' || COALESCE(string_agg(start_line::text, ',') FILTER (WHERE status = 'false_positive'), 'none')
		FROM findings WHERE tenant_id = $1`)
	if want := fmt.Sprintf("%d stored, decided at %s", all, decided); got != want {
		s.t.Fatalf("%s: %s, want %s", when, got, want)
	}
}

func (s *lineScans) status(line int) string {
	s.t.Helper()
	return s.text(`SELECT COALESCE(string_agg(status, ',' ORDER BY status), 'none') FROM findings WHERE tenant_id = $1 AND start_line = $2`, line)
}

// linked checks that both timelines name the other finding.
func (s *lineScans) linked(pairs int) {
	s.t.Helper()
	s.linkedOn(2*pairs, 2*pairs)
}

// linkedPairs is linked for several new findings of one decided one.
func (s *lineScans) linkedPairs(pairs int) {
	s.t.Helper()
	s.linkedOn(2*pairs, pairs+1)
}

func (s *lineScans) linkedOn(entries, findings int) {
	s.t.Helper()
	got := s.text(`SELECT count(*) || ' entries on ' || count(DISTINCT a.finding_id) || ' findings' FROM finding_activities a
		JOIN findings o ON o.tenant_id = a.tenant_id AND o.id::text = a.changes->>'linked_finding_id' AND o.id <> a.finding_id
		WHERE a.tenant_id = $1 AND a.activity_type = 'linked'`)
	if want := fmt.Sprintf("%d entries on %d findings", entries, findings); got != want {
		s.t.Fatalf("timeline: %s, want %s", got, want)
	}
}

// decidedThenMoved: decided at line 10 without code, the code arrives in a
// whole scan (one result, one finding: the decision goes with it), then moves.
// A finding keeps the line it was first stored with, so it still says 10.
func (s *lineScans) decidedThenMoved() {
	s.t.Helper()
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	s.ingest(s.whole(evalLine(10, "eval(x)")))
	s.want("the code arrived", 1, "10")
	s.ingest(s.whole(evalLine(60, "eval(x)")))
	s.want("the code moved", 1, "10")
}

func TestLineDecision_NewProblemWithoutCodeOnTheOldLineIsOpen(t *testing.T) {
	s := newLineScans(t)
	s.decidedThenMoved()
	s.ingest(s.whole(evalLine(10, "")))
	s.want("a result without code on the old line", 2, "10")
	if got := s.status(10); got != "false_positive,new" {
		t.Fatalf("line 10 holds %s, want the decided finding and an open one", got)
	}
	s.linked(1)
}

// A tool that leaves the code out now and then costs one extra finding, once.
func TestLineDecision_CodeLeftOutNowAndThenMakesOneFinding(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	s.ingest(s.whole(evalLine(10, "eval(x)")))
	for i := range 4 {
		s.ingest(s.whole(evalLine(10, "")))
		s.want(fmt.Sprintf("round %d, without code", i), 2, "10")
		s.ingest(s.whole(evalLine(10, "eval(x)")))
		s.want(fmt.Sprintf("round %d, with code", i), 2, "10")
	}
	s.linked(1)
}

// The sender asks which keys are known and leaves those results out.
func TestLineDecision_OldLineIsNotReportedAsKnown(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	line := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1`)
	known := func(when string, want int) {
		t.Helper()
		res, err := s.svc.CheckFingerprints(context.Background(), s.collector(), ingest.CheckFingerprintsInput{Fingerprints: []string{line}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Existing) != want || len(res.Missing) != 1-want {
			t.Fatalf("%s: known %v, missing %v", when, res.Existing, res.Missing)
		}
	}
	s.decide()
	known("decided, stored under the line", 1)
	s.ingest(s.whole(evalLine(10, "eval(x)")))
	s.ingest(s.whole(evalLine(60, "eval(x)")))
	known("the decided code left the line", 0)
	s.ingest(s.whole(evalLine(10, "")))
	known("the new problem is stored", 1)
	first := s.text(`SELECT id::text FROM findings WHERE tenant_id = $1 AND status = 'new'`)
	s.ingest(s.whole(evalLine(10, "")))
	s.want("the second report without code", 2, "10")
	known("after the second report", 1)
	if got := s.text(`SELECT f.id::text FROM findings f WHERE f.tenant_id = $1 AND f.fingerprint = $2`, line); got != first {
		t.Fatalf("the line belongs to %s, want the new finding %s", got, first)
	}
}

// Two lines the decided code has left are two problems.
func TestLineDecision_TwoOldLinesGiveTwoFindings(t *testing.T) {
	s := newLineScans(t)
	s.decidedThenMoved()
	k, ok := vulnerability.SASTLineIdentity(vulnerability.SASTIdentityInput{
		Asset: s.text(`SELECT asset_id::text FROM findings WHERE tenant_id = $1`), Rule: "py.eval", Path: "app/run.py", StartLine: 20})
	if !ok {
		t.Fatal("no line key")
	}
	if _, err := s.db.Exec(`INSERT INTO finding_fingerprints (tenant_id, fingerprint, finding_id, version)
		SELECT tenant_id, $2, id, $3 FROM findings WHERE tenant_id = $1`, s.tn.tenant.String(), k.Fingerprint(), vulnerability.IdentityVersion); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"first report", "second report"} {
		s.ingest(s.whole(evalLine(10, ""), evalLine(20, "")))
		s.want(when, 3, "10")
		if a, b := s.status(10), s.status(20); a != "false_positive,new" || b != "new" {
			t.Fatalf("%s: line 10 %s, line 20 %s", when, a, b)
		}
		s.linkedPairs(2)
	}
}

func TestLineDecision_UndecidedFormerLineStaysKnown(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	line := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1`)
	s.ingest(s.whole(evalLine(10, "eval(x)")))
	res, err := s.svc.CheckFingerprints(context.Background(), s.collector(), ingest.CheckFingerprintsInput{Fingerprints: []string{line}})
	if err != nil || len(res.Existing) != 1 {
		t.Fatalf("known = %+v, %v", res, err)
	}
	s.ingest(s.whole(evalLine(10, "")))
	s.want("an open finding keeps its former key", 1, "none")
}

// The first report with code moves a decision only when nothing is in doubt.
func TestLineDecision_FirstCodeMovesTheDecisionOnlyWhenCertain(t *testing.T) {
	code := evalLine(10, "eval(x)")
	other := evalLine(60, "eval(y)")
	edit := func(f func(*ctis.ReportMetadata)) func(*lineScans) *ctis.Report {
		return func(s *lineScans) *ctis.Report {
			r := s.whole(code)
			f(&r.Metadata)
			return r
		}
	}
	for name, c := range map[string]struct {
		stored []ctis.Finding
		report func(*lineScans) *ctis.Report
		all    int
		// once: a change scan never repeats a result the base has, so the
		// same report again names another copy (twin snippets).
		once bool
	}{
		"two results of the rule in the file": {report: func(s *lineScans) *ctis.Report { return s.whole(other, code) }, all: 3},
		"two stored findings of the rule in the file": {stored: []ctis.Finding{evalLine(20, "")},
			report: func(s *lineScans) *ctis.Report { return s.whole(code) }, all: 3},
		"a partial report that is not a sensor's": {report: edit(func(m *ctis.ReportMetadata) { m.CoverageType = ctis.CoveragePartial }), all: 2},
		"a scan of a change":                      {report: edit(func(m *ctis.ReportMetadata) { m.CoverageType = ctis.CoverageIncremental }), all: 2, once: true},
		"a whole scan of another branch": {report: edit(func(m *ctis.ReportMetadata) {
			m.Branch.Name, m.Branch.IsDefaultBranch = "feature/x", false
		}), all: 2},
		"another branch, no default known": {report: func(s *lineScans) *ctis.Report {
			s.noDefaultBranch()
			r := s.whole(code)
			r.Metadata.Branch.Name, r.Metadata.Branch.IsDefaultBranch = "feature/x", false
			return r
		}, all: 2},
		"a whole scan with an unfinished target": {report: edit(func(m *ctis.ReportMetadata) {
			m.Targets = []ctis.TargetOutcome{{Target: "repo", Kind: ctis.AssetTypeRepository, State: ctis.TargetUnfinished}}
		}), all: 2},
		"one document of several": {report: edit(func(m *ctis.ReportMetadata) { m.Segment = &ctis.Segment{Index: 0, Count: 2} }), all: 2},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLineScans(t)
			s.ingest(s.whole(append([]ctis.Finding{evalLine(10, "")}, c.stored...)...))
			s.decide()
			s.ingest(c.report(s))
			s.want("the first report with code", c.all, "10")
			if got := s.status(10); got != "false_positive,new" {
				t.Fatalf("line 10 holds %s, want the decided finding and an open one", got)
			}
			if got := s.text(`SELECT count(*)::text FROM findings WHERE tenant_id = $1 AND status = 'false_positive' AND COALESCE(snippet, '') = ''`); got != "1" {
				t.Fatal("the decision took over the code")
			}
			s.linked(1)
			if c.once {
				return
			}
			s.ingest(c.report(s))
			s.want("the same report again", c.all, "10")
			s.linked(1)
		})
	}
}

// The decision goes with the code when one result and one finding match: in a
// complete scan, and in a report that does not state its coverage.
func TestLineDecision_FirstCodeTakesTheDecisionWhenCertain(t *testing.T) {
	for name, coverage := range map[string]ctis.CoverageType{"complete": ctis.CoverageFull, "not stated": ""} {
		t.Run(name, func(t *testing.T) {
			s := newLineScans(t)
			s.ingest(s.whole(evalLine(10, "")))
			s.decide()
			r := s.whole(evalLine(10, "eval(x)"))
			r.Metadata.CoverageType = coverage
			s.ingest(r)
			s.want("the code arrived", 1, "10")
			s.linked(0)
		})
	}
}

// A stored identity without its fields does not stop the report: nobody can
// tell what the finding is keyed on, so the result opens on its own.
func TestLineDecision_StoredIdentityWithoutFieldsDoesNotStopTheReport(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	if got := s.text(`WITH u AS (UPDATE findings SET identity_key = identity_key - 'fields' WHERE tenant_id = $1 RETURNING identity_key)
		SELECT string_agg((identity_key->>'kind') || ' ' || (identity_key ? 'fields')::text, ',') FROM u`); got != "sast false" {
		t.Fatalf("stored identity: %s", got)
	}
	for _, when := range []string{"first report", "second report"} {
		s.ingest(s.whole(evalLine(10, "eval(x)")))
		s.want(when, 2, "10")
		if got := s.status(10); got != "false_positive,new" {
			t.Fatalf("%s: line 10 holds %s", when, got)
		}
		s.linked(1)
	}
}

func (s *lineScans) noDefaultBranch() {
	s.t.Helper()
	if _, err := s.db.Exec(`UPDATE repository_branches SET is_default = false, default_source = NULL
		WHERE repository_id IN (SELECT id FROM assets WHERE tenant_id = $1)`, s.tn.tenant.String()); err != nil {
		s.t.Fatal(err)
	}
}

// newSensorLineScans: the first report is stored as a trusted one, sensorScan
// then sends as the sensor does.
func newSensorLineScans(t *testing.T) *lineScans {
	r, _ := newBindingV2Rig(t)
	return &lineScans{v2Rig: r, tn: r.newTenant("semgrep"), opts: ingest.Options{Binding: ingest.TrustedBinding(), Admitted: true}}
}

// sensorScan sends a scan of a repository in one piece. A sensor calls each of
// them partial and does not say which branch is the default.
func (s *lineScans) sensorScan(edit func(*ctis.ReportMetadata), fs ...ctis.Finding) {
	s.t.Helper()
	seg := s.whole(fs...)
	seg.Metadata.CoverageType, seg.Metadata.Branch = ctis.CoveragePartial, &ctis.BranchInfo{Name: "main"}
	if edit != nil {
		edit(&seg.Metadata)
	}
	cmd := s.runCommand(s.tn, "semgrep", "", "completed", 0)
	rep := s.openAs(s.tn, shared.NewID().String(), "worker", &cmd, seg)
	rep.ImplicitCommit = true
	if _, err := s.db.Exec(`UPDATE ingest_reports SET implicit_commit = true WHERE id = $1`, rep.ID.String()); err != nil {
		s.t.Fatal(err)
	}
	s.put(s.tn, rep, 0, seg)
	s.process(rep, 0)
}

// decision is the decided finding with its timeline, without the links.
func (s *lineScans) decision() string {
	s.t.Helper()
	return s.text(`SELECT string_agg(f.id || ' ' || f.status || ' ' || COALESCE(f.resolution, '') || ' ' || COALESCE(f.closure_reason, '') || ' ' || COALESCE(f.snippet, '')
		|| ' ' || (SELECT count(*) FROM finding_activities a WHERE a.finding_id = f.id AND a.activity_type <> 'linked'), ';') FROM findings f
		WHERE f.tenant_id = $1 AND f.status = 'false_positive'`)
}

func TestLineDecision_SensorScanMovesTheDecisionOnlyWhenNothingIsInDoubt(t *testing.T) {
	code := evalLine(10, "eval(x)")
	branch := func(name string) func(*ctis.ReportMetadata) {
		return func(m *ctis.ReportMetadata) { m.Branch.Name = name }
	}
	for name, c := range map[string]struct {
		stored    []ctis.Finding
		send      []ctis.Finding
		edit      func(*ctis.ReportMetadata)
		noDefault bool
		moves     bool
		all       int
		// linked: how many new findings name the decided one.
		linked int
	}{
		"one result, one finding":                 {send: []ctis.Finding{code}, moves: true, all: 1},
		"the finding's branch, no default stored": {send: []ctis.Finding{code}, noDefault: true, moves: true, all: 1},
		"two results in the file":                 {send: []ctis.Finding{code, evalLine(30, "eval(z)")}, all: 3, linked: 1},
		"two stored findings":                     {stored: []ctis.Finding{evalLine(20, "")}, send: []ctis.Finding{code}, all: 3, linked: 1},
		// No key in common: nothing links the two.
		"another line":                         {send: []ctis.Finding{evalLine(20, "eval(x)")}, all: 2},
		"another branch":                       {send: []ctis.Finding{code}, edit: branch("feature/x"), all: 2, linked: 1},
		"another branch, no default stored":    {send: []ctis.Finding{code}, edit: branch("feature/x"), noDefault: true, all: 2, linked: 1},
		"no coverage stated":                   {send: []ctis.Finding{code}, edit: func(m *ctis.ReportMetadata) { m.CoverageType = "" }, all: 2, linked: 1},
		"stopped, the unfinished target named": {send: []ctis.Finding{code}, edit: unfinishedRepo, all: 2, linked: 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSensorLineScans(t)
			s.ingest(s.whole(append([]ctis.Finding{evalLine(10, "")}, c.stored...)...))
			s.decide()
			if c.noDefault {
				s.noDefaultBranch()
			}
			before := s.decision()
			s.sensorScan(c.edit, c.send...)
			s.want("the scan with code", c.all, "10")
			s.linked(c.linked)
			if after := s.decision(); !c.moves && after != before {
				t.Fatalf("the decided finding changed: %s, was %s", after, before)
			}
			if c.moves && s.text(`SELECT COALESCE(snippet, '') FROM findings WHERE tenant_id = $1`) == "" {
				t.Fatal("the decided finding did not get the code")
			}
		})
	}
}

func unfinishedRepo(m *ctis.ReportMetadata) {
	m.Targets = []ctis.TargetOutcome{{Target: "repo", Kind: ctis.AssetTypeRepository, State: ctis.TargetUnfinished}}
}

// NOT a safe case: this scan stopped part-way and does not say so, so it looks
// like any other scan of a sensor and moves the decision. Another result of
// the rule may be missing from it. Accepted: every report did this before.
func TestLineDecision_AcceptedRisk_StoppedSensorScanThatSaysNothingMovesTheDecision(t *testing.T) {
	s := newSensorLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	s.sensorScan(nil, evalLine(10, "eval(x)"))
	s.want("a stopped scan", 1, "10")
}

// Each part of a report shows some of the results only.
func TestLineDecision_ReportInPartsNeverMovesADecision(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	s := &lineScans{v2Rig: r, tn: r.newTenant("semgrep"), opts: ingest.Options{Binding: ingest.TrustedBinding(), Admitted: true}}
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	cmd := s.runCommand(s.tn, "semgrep", "", "completed", 0)
	rep := s.openAs(s.tn, shared.NewID().String(), "worker", &cmd, s.whole())
	s.put(s.tn, rep, 0, s.whole(evalLine(10, "eval(y)")))
	s.put(s.tn, rep, 1, s.whole(evalLine(60, "eval(x)")))
	s.process(rep, 0)
	s.process(rep, 1)
	if !s.commit(s.tn, rep, 2) {
		t.Fatal("commit")
	}
	s.want("two parts", 3, "10")
	if got := s.status(10); got != "false_positive,new" {
		t.Fatalf("line 10 holds %s", got)
	}
}

// An open finding has no decision to protect: it is re-keyed as before.
func TestLineDecision_OpenFindingTakesTheCode(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	r := s.whole(evalLine(10, "eval(x)"))
	r.Metadata.CoverageType = ctis.CoveragePartial
	s.ingest(r)
	s.want("the code arrived", 1, "none")
}

// A result without code whose version-1 key is a former key of a decided
// finding still under an older key version must not pull that finding back to
// the line.
func TestLineDecision_VersionOneKeyDoesNotMoveADecidedFinding(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(60, "eval(x)")))
	bare := evalLine(10, "")
	id, err := shared.IDFromString(s.text(`SELECT asset_id::text FROM findings WHERE tenant_id = $1`))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE findings SET status = 'false_positive', resolution = 'false_positive', closure_reason = 'detection_error', fingerprint_version = 2
			WHERE tenant_id = $1 AND $2 <> ''`,
		`INSERT INTO finding_fingerprints (tenant_id, fingerprint, finding_id, version) SELECT tenant_id, $2, id, 1 FROM findings WHERE tenant_id = $1`,
	} {
		if _, err := s.db.Exec(q, s.tn.tenant.String(), ingest.VersionOneFingerprint(id, &bare, &ctis.Tool{Name: "semgrep"})); err != nil {
			t.Fatal(err)
		}
	}
	s.ingest(s.whole(bare))
	s.want("a result without code", 2, "60")
	if got := s.status(10); got != "new" {
		t.Fatalf("the new problem is %s, want new", got)
	}
}

// The same the other way round: the version-1 key of a result with code leads
// to a decided finding stored without it under an older key version. A partial
// scan does not say which is which.
func TestLineDecision_VersionOneKeyDoesNotTakeADecisionForCode(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	code := evalLine(10, "eval(x)")
	id, err := shared.IDFromString(s.text(`SELECT asset_id::text FROM findings WHERE tenant_id = $1`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE findings SET fingerprint_version = 2 WHERE tenant_id = $1`, s.tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO finding_fingerprints (tenant_id, fingerprint, finding_id, version)
		SELECT tenant_id, $2, id, 1 FROM findings WHERE tenant_id = $1 ON CONFLICT DO NOTHING`,
		s.tn.tenant.String(), ingest.VersionOneFingerprint(id, &code, &ctis.Tool{Name: "semgrep"})); err != nil {
		t.Fatal(err)
	}
	r := s.whole(code)
	r.Metadata.CoverageType = ctis.CoveragePartial
	s.ingest(r)
	s.want("a result with code", 2, "10")
	s.linked(1)
}

// flakyDecisions fails the lookup of decided findings while fails is above zero.
type flakyDecisions struct {
	*postgres.FindingRepository
	fails atomic.Int32
}

func (f *flakyDecisions) DecidedSASTKeys(ctx context.Context, tenantID shared.ID, fps []string) (map[string]vulnerability.DecidedSASTKey, error) {
	if f.fails.Add(-1) >= 0 {
		return nil, errors.New("connection failure")
	}
	return f.FindingRepository.DecidedSASTKeys(ctx, tenantID, fps)
}

func TestLineDecision_FailedLookupStoresNothingAndRunsAgain(t *testing.T) {
	var ff *flakyDecisions
	r := newV2RigRepos(t, ingest.DefaultBlindingGuard(), &v2RigRepos{findings: func(p *postgres.FindingRepository) vulnerability.FindingRepository {
		ff = &flakyDecisions{FindingRepository: p}
		return ff
	}}, nil)
	s := &lineScans{v2Rig: r, tn: r.newTenant("semgrep")}
	s.decidedThenMoved()
	ff.fails.Store(1)
	rep := s.whole(evalLine(10, ""), evalLine(60, "eval(x)"))
	if _, err := s.svc.Ingest(context.Background(), s.agent(), ingest.Input{Report: rep}); !errors.Is(err, ingest.ErrRetryLater) {
		t.Fatalf("err = %v, want a retry", err)
	}
	s.want("the lookup failed", 1, "10")
	ff.fails.Store(0)
	s.ingest(rep)
	s.want("the report ran again", 2, "10")
	s.linked(1)
}
