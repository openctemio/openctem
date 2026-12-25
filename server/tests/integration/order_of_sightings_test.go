package integration

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Which sighting is newer (docs/architecture/branch-only-findings.md, "Which
// run is newer"): the pipeline number the code host signed decides, not the
// runner's clock and not who uploads last.

// job is one CI job of pipeline number; its commit follows the number unless
// sha is given.
type job struct{ id, tok string }

func (r *defaultRig) open(t *testing.T, branch string, number int, sha string) job {
	t.Helper()
	return r.openAttempt(t, branch, number, sha, "1")
}

// openAttempt is a job of the given attempt: GitHub keeps the run's number
// when somebody runs it again.
func (r *defaultRig) openAttempt(t *testing.T, branch string, number int, sha, attempt string) job {
	t.Helper()
	if sha == "" {
		sha = fmt.Sprintf("%040d", number)
	}
	return opened(t)(r.exchangeWith(r.tenant, r.jobToken(t, branch, number, sha, attempt), nil))
}

// share is a job of develop that joins the one run of its pipeline.
func (r *defaultRig) share(t *testing.T, number int, attempt string) job {
	t.Helper()
	resp, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]any{"tenant_id": r.tenant.String(),
		"id_token": r.jobToken(t, "develop", number, fmt.Sprintf("%040d", number), attempt), "aggregate": true})
	return opened(t)(resp.StatusCode, ex)
}

func (r *defaultRig) jobToken(t *testing.T, branch string, number int, sha, attempt string) string {
	t.Helper()
	return r.idp.sign(t, map[string]any{
		"iss": cirun.GitHubIssuer, "aud": r.cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
		"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77",
		"actor": "dev", "run_attempt": attempt, "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
	}, map[string]any{"jti": shared.NewID().String(), "ref": "refs/heads/" + branch, "event_name": "push",
		"sha": sha, "run_id": fmt.Sprint(number)})
}

func opened(t *testing.T) func(int, map[string]any) job {
	return func(code int, ex map[string]any) job {
		t.Helper()
		if code != http.StatusCreated {
			t.Fatalf("exchange: %d %v", code, ex)
		}
		return job{ex["run_id"].(string), ex["token"].(string)}
	}
}

func (r *defaultRig) send(t *testing.T, j job, made time.Time, f ...ctis.Finding) {
	t.Helper()
	rep := ciReport(defaultRepoName, f...)
	rep.Metadata.CoverageType, rep.Tool, rep.Metadata.GeneratedAt = ctis.CoverageFull, toolWith("1.0.0", rulesA), made
	if resp, up := r.upload(j.id, j.tok, rep); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, up)
	}
}

func (r *defaultRig) judge(t *testing.T, j job) {
	t.Helper()
	if resp, v := r.post("/api/v1/ci/runs/"+j.id+"/evaluate", j.tok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
}

// whole is a whole run: one job, uploaded and judged.
func (r *defaultRig) whole(t *testing.T, branch string, number int, sha string, f ...ctis.Finding) {
	t.Helper()
	j := r.open(t, branch, number, sha)
	r.send(t, j, time.Now().UTC(), f...)
	r.judge(t, j)
}

func (r *defaultRig) want(t *testing.T, when, rule string, open bool) {
	t.Helper()
	got := r.status(t, rule)
	if (got != "resolved") != open {
		t.Errorf("%s: finding %s is %s, want open=%v", when, rule, got, open)
	}
}

// wantCommit checks that develop's last commit is the pipeline's.
func (r *defaultRig) wantCommit(t *testing.T, number int) {
	t.Helper()
	var sha string
	if err := r.db.QueryRowContext(t.Context(), `SELECT last_commit_sha FROM repository_branches WHERE repository_id = $1 AND name = 'develop'`, r.repo.String()).Scan(&sha); err != nil {
		t.Fatal(err)
	}
	if sha != fmt.Sprintf("%040d", number) {
		t.Errorf("the branch's last commit is %s, want the one of pipeline %d", sha, number)
	}
}

func (r *defaultRig) branchRow(t *testing.T, branch, rule string) (s string) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT o.status FROM finding_branch_occurrences o JOIN repository_branches b ON b.id = o.branch_id
		JOIN findings f ON f.id = o.finding_id WHERE f.tenant_id = $1 AND b.name = $2 AND f.rule_id = $3`,
		r.tenant.String(), branch, rule).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *defaultRig) lines(t *testing.T, rule, reason string) (n int) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities a JOIN findings f ON f.id = a.finding_id
		WHERE f.tenant_id = $1 AND f.rule_id = $2 AND a.changes->>'reason' = $3`, r.tenant.String(), rule, reason).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// closedRig has k open and x closed by pipeline 2002 of develop.
func closedRig(t *testing.T) (*defaultRig, ctis.Finding, ctis.Finding) {
	t.Helper()
	k, x := odFinding("go.kept", 3), odFinding("go.back", 9)
	r := newDefaultRig(t, "develop", "develop", k)
	r.whole(t, "develop", 2001, "", k, x)
	r.whole(t, "develop", 2002, "", k)
	if s := r.status(t, "go.back"); s != "resolved" {
		t.Fatalf("setup: pipeline 2002 no longer reports the finding: it is %s", s)
	}
	return r, k, x
}

func TestOrder_SlowRunnerClockStillReopens(t *testing.T) {
	r, k, x := closedRig(t)
	j := r.open(t, "develop", 2003, "")
	r.send(t, j, time.Now().UTC().Add(-time.Hour), k, x)
	r.judge(t, j)
	r.want(t, "reported by the next pipeline, whose runner is an hour behind", "go.back", true)
}

// A finding a person closed reopens when a run that started later reports it,
// whatever its runner's clock says.
func TestOrder_SlowRunnerClockReopensWhatAPersonClosed(t *testing.T) {
	k, x := odFinding("go.kept", 3), odFinding("go.back", 9)
	r := newDefaultRig(t, "develop", "develop", k)
	r.whole(t, "develop", 2001, "", k, x)
	r.exec(t, `UPDATE findings SET status = 'resolved', resolved_at = NOW() WHERE tenant_id = $1 AND rule_id = 'go.back'`, r.tenant.String())
	j := r.open(t, "develop", 2002, "")
	r.send(t, j, time.Now().UTC().Add(-time.Hour), k, x)
	r.judge(t, j)
	r.want(t, "reported by a pipeline that started after the person closed it", "go.back", true)
}

// The newest commit's report decides, also when it arrives last.
func TestOrder_SlowJobOfTheNewestCommitReopens(t *testing.T) {
	k, x := odFinding("go.kept", 3), odFinding("go.back", 9)
	r := newDefaultRig(t, "develop", "develop", k)
	r.whole(t, "develop", 2001, "", k, x)
	newest := r.open(t, "develop", 2003, "")
	made := time.Now().UTC()
	r.whole(t, "develop", 2002, "", k)
	r.want(t, "after the older run", "go.back", false)
	r.send(t, newest, made, k, x)
	r.judge(t, newest)
	r.want(t, "reported by the newest commit", "go.back", true)
	r.whole(t, "develop", 2004, "", k)
	r.want(t, "the next pipeline no longer reports it", "go.back", false)
}

// An older pipeline never reopens what a newer one no longer reported.
func TestOrder_OldPipelineReopensNothing(t *testing.T) {
	r, k, x := closedRig(t)
	r.whole(t, "develop", 2001, "", k, x)
	r.want(t, "pipeline 2001 run again after 2002 closed it", "go.back", false)
	if s := r.branchRow(t, "develop", "go.back"); s != "auto_fixed" {
		t.Errorf("the finding on the branch is %s after an old pipeline, want auto_fixed", s)
	}
	if n := r.lines(t, "go.back", "seen_in_older_commit"); n != 1 {
		t.Errorf("%d timeline lines say it was seen in an older commit, want 1", n)
	}
	// The next new pipeline still reopens it.
	r.whole(t, "develop", 2003, "", k, x)
	r.want(t, "reported by a newer pipeline", "go.back", true)
}

// An older pipeline never closes what a newer one reported, and the branch
// stays on the newer commit.
func TestOrder_OldPipelineClosesNothing(t *testing.T) {
	k, b := odFinding("go.kept", 3), odFinding("go.new", 12)
	r := newDefaultRig(t, "develop", "develop", k)
	r.whole(t, "develop", 2001, "", k)
	r.whole(t, "develop", 2002, "", k, b)
	r.whole(t, "develop", 2001, "", k)
	r.want(t, "pipeline 2001 run again after 2002 brought it", "go.new", true)
	if s := r.branchRow(t, "develop", "go.new"); s != "open" {
		t.Errorf("the finding on the branch is %s after an old pipeline, want open", s)
	}
	r.wantCommit(t, 2002)
	r.whole(t, "develop", 2003, "", k)
	r.want(t, "a newer pipeline no longer reports it", "go.new", false)
}

// Of two pipelines at the same time the one of the newer commit decides,
// whichever ends last.
func TestOrder_CrossedPipelines(t *testing.T) {
	k, x, b := odFinding("go.kept", 3), odFinding("go.back", 9), odFinding("go.new", 12)
	r := newDefaultRig(t, "develop", "develop", k)
	r.whole(t, "develop", 2001, "", k, x)
	older, newer := r.open(t, "develop", 2002, ""), r.open(t, "develop", 2003, "")
	r.send(t, newer, time.Now().UTC(), k, b)
	r.judge(t, newer)
	r.want(t, "fixed in the newest commit", "go.back", false)
	r.send(t, older, time.Now().UTC(), k, x)
	r.judge(t, older)
	r.want(t, "still in the older commit", "go.back", false)
	r.want(t, "not yet in the older commit", "go.new", true)
	if s := r.branchRow(t, "develop", "go.new"); s != "open" {
		t.Errorf("the finding on the branch is %s, want open", s)
	}
	r.wantCommit(t, 2003)
}

// A finding only an old pipeline reports was never known: it is stored open.
func TestOrder_OldPipelineAddsWhatNobodyKnew(t *testing.T) {
	r, k, x := closedRig(t)
	r.whole(t, "develop", 2000, "", k, x, odFinding("go.unknown", 30))
	r.want(t, "first seen by an old pipeline", "go.unknown", true)
	r.whole(t, "develop", 2003, "", k)
	r.want(t, "a newer pipeline does not report it", "go.unknown", false)
}

// The default branch says nothing about a release line: what a protected
// branch reports is there, also when its report was made before the default
// branch closed the finding.
func TestOrder_ProtectedBranchReopensWhatTheDefaultBranchClosed_Wanted(t *testing.T) {
	k, x := odFinding("go.kept", 3), odFinding("go.back", 9)
	r := newDefaultRig(t, "develop", "develop", k)
	r.whole(t, "release", 2000, "", k)
	r.exec(t, `UPDATE repository_branches SET is_protected = true WHERE repository_id = $1 AND name = 'release'`, r.repo.String())
	r.whole(t, "develop", 2001, "", k, x)
	line := r.open(t, "release", 2002, "")
	made := time.Now().UTC()
	r.whole(t, "develop", 2003, "", k)
	r.want(t, "fixed on the default branch", "go.back", false)
	r.send(t, line, made, k, x)
	r.judge(t, line)
	r.want(t, "reported on the protected branch", "go.back", true)
	if s := r.branchRow(t, "release", "go.back"); s != "open" {
		t.Errorf("the finding on the protected branch is %s, want open", s)
	}
	if s := r.branchRow(t, "develop", "go.back"); s != "auto_fixed" {
		t.Errorf("the finding on the default branch is %s, want auto_fixed", s)
	}
	r.whole(t, "develop", 2004, "", k)
	r.want(t, "the default branch scanned again", "go.back", true)
}

// The same commit scanned again is never older, and a branch set back gets a
// new pipeline, which closes.
func TestOrder_SameCommitAndBranchSetBack(t *testing.T) {
	r, k, x := closedRig(t)
	r.whole(t, "develop", 2003, "", k, x)
	r.want(t, "back", "go.back", true)
	r.whole(t, "develop", 2004, fmt.Sprintf("%040d", 2002), k)
	r.want(t, "the branch was set back to the commit without it", "go.back", false)
	r.whole(t, "develop", 2004, fmt.Sprintf("%040d", 2002), k, x)
	r.want(t, "the newest commit scanned again reports it", "go.back", true)
}

// A quick job of another tool on a newer commit does not make the slow scan
// of this tool "older".
func TestOrder_AnotherToolsNewerRunDecidesNothing(t *testing.T) {
	r, k, x := closedRig(t)
	slow := r.open(t, "develop", 2003, "")
	quick := r.open(t, "develop", 2004, "")
	rep := ciReport(defaultRepoName)
	rep.Metadata.CoverageType, rep.Tool = ctis.CoverageFull, &ctis.Tool{Name: "betterleaks", Version: "1.0.0", Techniques: []ctis.Technique{ctis.TechniqueSecret}}
	if resp, up := r.upload(quick.id, quick.tok, rep); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, up)
	}
	r.judge(t, quick)
	r.send(t, slow, time.Now().UTC(), x)
	r.judge(t, slow)
	r.want(t, "reported again", "go.back", true)
	r.want(t, "no longer reported", "go.kept", false)
	_ = k
}

// The jobs of one pipeline share its run and its place in the order, a job of
// a later attempt included.
func TestOrder_JobsOfOnePipeline(t *testing.T) {
	r, k, x := closedRig(t)
	b := odFinding("go.new", 12)
	first, second := r.share(t, 2003, "1"), r.share(t, 2003, "1")
	if first.id != second.id {
		t.Fatal("setup: the two jobs do not share a run")
	}
	r.send(t, first, time.Now().UTC(), k)
	r.whole(t, "develop", 2004, "", k, b)
	r.send(t, second, time.Now().UTC(), k, x)
	r.judge(t, second)
	r.want(t, "reported by a late job of an older pipeline", "go.back", false)
	r.want(t, "not known to the older pipeline", "go.new", true)
	late := r.share(t, 2003, "2")
	r.send(t, late, time.Now().UTC(), k, x)
	r.judge(t, late)
	r.want(t, "reported by the older pipeline's next attempt", "go.back", false)
	r.want(t, "not known to the older pipeline's next attempt", "go.new", true)

	// In the newest pipeline what one of its jobs reports is there.
	first, second = r.share(t, 2005, "1"), r.share(t, 2005, "1")
	r.send(t, first, time.Now().UTC(), k, x)
	r.send(t, second, time.Now().UTC(), k)
	r.judge(t, second)
	r.want(t, "reported by one job of the newest pipeline", "go.back", true)
	r.want(t, "reported by no job of the newest pipeline", "go.new", false)
}

// A run started again at GitHub keeps its number with the next attempt: an
// old one stays old, the newest one stays the newest.
func TestOrder_NextAttemptOfARun(t *testing.T) {
	r, k, x := closedRig(t)
	b := odFinding("go.new", 12)
	r.whole(t, "develop", 2003, "", k, b)
	again := func(number int, f ...ctis.Finding) {
		t.Helper()
		j := r.openAttempt(t, "develop", number, "", "2")
		r.send(t, j, time.Now().UTC(), f...)
		r.judge(t, j)
	}
	again(2001, k, x)
	r.want(t, "the second attempt of an old run reports it", "go.back", false)
	r.want(t, "the second attempt of an old run does not know it", "go.new", true)
	again(2003, k, x)
	r.want(t, "the second attempt of the newest run reports it", "go.back", true)
	r.want(t, "the second attempt scans the same commit, whose first one reported it", "go.new", true)
	r.whole(t, "develop", 2004, "", k)
	r.want(t, "the next pipeline no longer reports it", "go.new", false)
}

// The next run brings a finding whose status does not match the newest commit
// in line with it, in both directions.
func TestOrder_NextRunRepairs(t *testing.T) {
	r, k, x := closedRig(t)
	b := odFinding("go.new", 12)
	r.whole(t, "develop", 2003, "", k, b)
	r.exec(t, `UPDATE findings SET status = 'new', resolved_at = NULL, resolution = NULL WHERE tenant_id = $1 AND rule_id = 'go.back'`, r.tenant.String())
	r.exec(t, `UPDATE findings SET status = 'resolved', resolution = 'auto_fixed', closure_reason = 'fixed', verification = 'covered_scan', resolved_at = NOW()
		WHERE tenant_id = $1 AND rule_id = 'go.new'`, r.tenant.String())
	r.exec(t, `UPDATE finding_branch_occurrences o SET status = CASE f.rule_id WHEN 'go.new' THEN 'auto_fixed' ELSE 'open' END
		FROM findings f WHERE f.id = o.finding_id AND f.tenant_id = $1 AND f.rule_id IN ('go.new', 'go.back')`, r.tenant.String())
	r.whole(t, "develop", 2004, "", k, b)
	r.want(t, "stored as closed, and reported by the next run", "go.new", true)
	r.want(t, "stored as open, and not reported by the next run", "go.back", false)
	_ = x
}
