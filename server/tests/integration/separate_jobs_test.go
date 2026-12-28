package integration

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// Jobs of one pipeline that run the same tool over different parts, each as a
// run of its own or in one shared run (docs/architecture/branch-only-findings.md,
// "CI runs that close findings"). What one job reports is in the commit,
// whatever the others say; what no job reports any more closes once as many
// jobs ran as when it was last reported.

var (
	jobFront = odFinding("go.front", 3)
	jobBack  = odFinding("go.back", 9)
	jobSide  = odFinding("go.side", 12)
	// jobFirst only makes the branch known.
	jobFirst = odFinding("go.first", 40)
)

// part sends a full report of the tool with the named rules ("" names none).
func (r *defaultRig) part(t *testing.T, j job, rules string, f ...ctis.Finding) {
	t.Helper()
	r.partOf(t, j, toolWith("1.0.0", rules), time.Now().UTC(), f...)
}

func (r *defaultRig) partOf(t *testing.T, j job, tool *ctis.Tool, made time.Time, f ...ctis.Finding) {
	t.Helper()
	rep := ciReport(r.name(t), f...)
	rep.Metadata.CoverageType, rep.Tool, rep.Metadata.GeneratedAt = ctis.CoverageFull, tool, made
	if resp, up := r.upload(j.id, j.tok, rep); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, up)
	}
}

func (r *defaultRig) name(t *testing.T) (n string) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT name FROM assets WHERE id = $1`, r.repo.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// alone is one job as a run of its own, uploaded and judged.
func (r *defaultRig) alone(t *testing.T, number int, attempt string, f ...ctis.Finding) {
	t.Helper()
	j := r.openAttempt(t, "develop", number, "", attempt)
	r.part(t, j, "", f...)
	r.judge(t, j)
}

// failed is a job whose scanner failed: it reports nothing of its part.
func (r *defaultRig) failed(t *testing.T, j job) {
	t.Helper()
	r.part(t, j, "")
	if resp, v := r.post("/api/v1/ci/runs/"+j.id+"/evaluate", j.tok, map[string]any{"scan_failures": 1}); resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
}

// state checks the finding and its row on develop.
func (r *defaultRig) state(t *testing.T, when, rule string, open bool) {
	t.Helper()
	r.want(t, when, rule, open)
	want := "auto_fixed"
	if open {
		want = "open"
	}
	if s := r.branchRow(t, "develop", rule); s != want {
		t.Errorf("%s: %s on the branch is %s, want %s", when, rule, s, want)
	}
}

// kept checks that the finding is open, its observation state ("stale" is
// marked no longer reported) and how many timeline lines say why.
func (r *defaultRig) kept(t *testing.T, when, rule, observed string, lines int) {
	t.Helper()
	r.state(t, when, rule, true)
	var got string
	if err := r.db.QueryRowContext(t.Context(), `SELECT observation_state FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), rule).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != observed {
		t.Errorf("%s: observation of %s is %s, want %s", when, rule, got, observed)
	}
	if n := r.lines(t, rule, "fewer_scans"); n != lines {
		t.Errorf("%s: %d timeline lines on %s, want %d", when, n, rule, lines)
	}
}

func TestSeparateJobs(t *testing.T) {
	kinds := []struct{ name, one, two string }{
		{"two folders", "", ""},
		{"two rule sets, not named", "", ""},
		{"two rule sets, named", rulesA, rulesB},
		{"two folders, the same rules named", rulesA, rulesA},
	}
	for _, k := range kinds {
		for _, swap := range []bool{false, true} {
			order := "the first job is judged first"
			if swap {
				order = "the second job is judged first"
			}
			t.Run("separate runs, "+k.name+", "+order, func(t *testing.T) {
				r := newDefaultRig(t, "develop", "develop", jobFirst)
				pipeline := func(number int, front, back []ctis.Finding) {
					one, two := r.open(t, "develop", number, ""), r.open(t, "develop", number, "")
					first := func() { r.part(t, one, k.one, front...); r.judge(t, one) }
					second := func() { r.part(t, two, k.two, back...); r.judge(t, two) }
					if swap {
						first, second = second, first
					}
					first()
					second()
				}
				for n := 2001; n <= 2002; n++ {
					pipeline(n, []ctis.Finding{jobFront}, []ctis.Finding{jobBack})
					r.state(t, fmt.Sprint(n), "go.front", true)
					r.state(t, fmt.Sprint(n), "go.back", true)
				}
				for _, rule := range []string{"go.front", "go.back"} {
					if n := r.moves(t, rule); n != 0 {
						t.Errorf("%s changed its status %d times while it was in the code", rule, n)
					}
				}
				pipeline(2003, nil, []ctis.Finding{jobBack})
				r.state(t, "fixed in front", "go.front", false)
				r.state(t, "fixed in front", "go.back", true)
				if n := r.moves(t, "go.back"); n != 0 {
					t.Errorf("go.back changed its status %d times while it was in the code", n)
				}
			})
		}
		t.Run("one shared run, "+k.name, func(t *testing.T) {
			r := newDefaultRig(t, "develop", "develop", jobFirst)
			pipeline := func(number int, front, back []ctis.Finding) {
				one, two := r.share(t, number, "1"), r.share(t, number, "1")
				r.part(t, one, k.one, front...)
				r.part(t, two, k.two, back...)
				r.judge(t, two)
			}
			for n := 2001; n <= 2002; n++ {
				pipeline(n, []ctis.Finding{jobFront}, []ctis.Finding{jobBack})
				r.state(t, fmt.Sprint(n), "go.front", true)
				r.state(t, fmt.Sprint(n), "go.back", true)
			}
			pipeline(2003, nil, []ctis.Finding{jobBack})
			r.state(t, "fixed in front", "go.front", false)
			r.state(t, "fixed in front", "go.back", true)
		})
	}
}

// moves counts the status changes in the finding's timeline.
func (r *defaultRig) moves(t *testing.T, rule string) (n int) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities a JOIN findings f ON f.id = a.finding_id
		WHERE f.tenant_id = $1 AND f.rule_id = $2 AND a.changes->>'new_status' IS NOT NULL AND a.changes->>'old_status' IS NOT NULL`,
		r.tenant.String(), rule).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A job that failed proves nothing about its part.
func TestSeparateJobs_OneFails(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	r.alone(t, 2001, "1", jobBack)
	r.failed(t, r.open(t, "develop", 2002, ""))
	r.alone(t, 2002, "1", jobFront)
	r.state(t, "its job failed", "go.back", true)
	r.alone(t, 2003, "1", jobFront)
	r.alone(t, 2003, "1", jobBack)
	r.state(t, "its job reports it again", "go.back", true)
	r.alone(t, 2004, "1", jobFront)
	r.alone(t, 2004, "1")
	r.state(t, "fixed, both jobs ran", "go.back", false)
	r.state(t, "still there", "go.front", true)
}

// GitHub counts attempts: jobs are counted within one.
func TestSeparateJobs_NextAttempt(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	for _, attempt := range []string{"1", "2"} {
		r.alone(t, 2001, attempt, jobFront)
		r.alone(t, 2001, attempt, jobBack)
	}
	r.alone(t, 2002, "1", jobFront)
	r.alone(t, 2002, "1")
	r.state(t, "fixed, after a pipeline whose jobs all ran twice", "go.back", false)

	r.alone(t, 2003, "1", jobFront)
	r.alone(t, 2003, "1", jobBack)
	r.state(t, "back again", "go.back", true)
	// Only the failed job runs again: neither attempt has both jobs.
	r.alone(t, 2004, "1", jobFront)
	r.failed(t, r.open(t, "develop", 2004, ""))
	r.alone(t, 2004, "2")
	r.state(t, "fixed, but no attempt has both jobs", "go.back", true)
	r.alone(t, 2005, "1", jobFront)
	r.state(t, "one of the two jobs of the next pipeline", "go.back", true)
	r.alone(t, 2005, "1")
	r.state(t, "both jobs of the next pipeline", "go.back", false)
}

// The next attempt scans the same commit: what the first one reported is there.
func TestSeparateJobs_NextAttemptKeeps(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	r.alone(t, 2001, "2")
	r.state(t, "not reported by the second attempt", "go.front", true)
	r.alone(t, 2002, "1")
	r.state(t, "not reported by the next pipeline", "go.front", false)
}

// A job taken out of the pipeline leaves its findings open and says so once.
func TestSeparateJobs_OneRemoved(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	r.alone(t, 2001, "1", jobBack)
	observed := func(when, want string, lines int) {
		t.Helper()
		r.kept(t, when, "go.back", want, lines)
	}
	r.alone(t, 2002, "1", jobFront)
	observed("the other job may still come", "present", 0)
	r.alone(t, 2003, "1", jobFront)
	observed("the second pipeline without the job", "stale", 1)
	r.alone(t, 2004, "1", jobFront)
	observed("the third", "stale", 1)
	// Reported once more, then the job is gone again: no second line so soon.
	r.alone(t, 2005, "1", jobFront)
	r.alone(t, 2005, "1", jobBack)
	observed("the job ran again", "present", 1)
	r.alone(t, 2006, "1", jobFront)
	r.alone(t, 2007, "1", jobFront)
	observed("gone again", "stale", 1)
	r.alone(t, 2008, "1", jobFront)
	r.alone(t, 2008, "1")
	r.state(t, "the job is back and no longer reports it", "go.back", false)
}

func TestSeparateJobs_ThreeJobs(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	pipeline := func(number int, front, back []ctis.Finding) {
		t.Helper()
		one, quiet, two := r.open(t, "develop", number, ""), r.open(t, "develop", number, ""), r.open(t, "develop", number, "")
		r.part(t, quiet, "")
		r.judge(t, quiet)
		r.part(t, one, "", front...)
		r.judge(t, one)
		if number > 2001 {
			r.state(t, fmt.Sprintf("%d, its job has not ended", number), "go.back", true)
		}
		r.part(t, two, "", back...)
		r.judge(t, two)
	}
	pipeline(2001, []ctis.Finding{jobFront}, []ctis.Finding{jobBack})
	pipeline(2002, []ctis.Finding{jobFront}, []ctis.Finding{jobBack})
	r.state(t, "2002", "go.front", true)
	r.state(t, "2002", "go.back", true)
	pipeline(2003, nil, []ctis.Finding{jobBack})
	r.state(t, "fixed in front", "go.front", false)
	r.state(t, "fixed in front", "go.back", true)
}

// A job of another tool is not counted: each tool closes its own.
func TestSeparateJobs_AnotherTool(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	other := &ctis.Tool{Name: "gosec", Version: "1.0.0"}
	scan := func(number int, tool *ctis.Tool, f ...ctis.Finding) {
		t.Helper()
		j := r.open(t, "develop", number, "")
		r.partOf(t, j, tool, time.Now().UTC(), f...)
		r.judge(t, j)
	}
	scan(2001, toolWith("1.0.0", ""), jobFront)
	scan(2001, other, jobBack)
	scan(2002, toolWith("1.0.0", ""))
	r.state(t, "fixed in front", "go.front", false)
	r.state(t, "another tool's", "go.back", true)
	scan(2002, other)
	r.state(t, "fixed", "go.back", false)
}

func TestSeparateJobs_ThenShared(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	shared := func(number int, front, back []ctis.Finding) {
		t.Helper()
		one, two := r.share(t, number, "1"), r.share(t, number, "1")
		r.part(t, one, "", front...)
		r.part(t, two, "", back...)
		r.judge(t, two)
	}
	r.alone(t, 2001, "1", jobFront)
	r.alone(t, 2001, "1", jobBack)
	shared(2002, nil, []ctis.Finding{jobBack})
	r.state(t, "fixed, one run holds both jobs", "go.front", false)
	r.state(t, "still there", "go.back", true)
	// Separate again: what one of the two jobs reports is there.
	r.alone(t, 2003, "1")
	r.alone(t, 2003, "1", jobBack)
	r.state(t, "still there", "go.back", true)
	r.alone(t, 2004, "1")
	r.state(t, "one of two separate jobs", "go.back", true)
	r.alone(t, 2004, "1")
	r.state(t, "both separate jobs", "go.back", false)
}

func TestSeparateJobs_SharedAndSeparate(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	both := func(number int, front []ctis.Finding) {
		t.Helper()
		one, two := r.share(t, number, "1"), r.share(t, number, "1")
		r.part(t, one, "", front...)
		r.part(t, two, "", jobBack)
		r.judge(t, two)
	}
	both(2001, []ctis.Finding{jobFront})
	r.alone(t, 2001, "1", jobSide)
	r.state(t, "the separate job does not see it", "go.front", true)
	both(2002, []ctis.Finding{jobFront})
	r.state(t, "the shared run does not see it", "go.side", true)
	r.alone(t, 2002, "1", jobSide)
	r.state(t, "the separate job does not see it", "go.back", true)
	both(2003, nil)
	r.state(t, "fixed, the separate job has not ended", "go.front", true)
	r.alone(t, 2003, "1", jobSide)
	r.state(t, "fixed, all ran", "go.front", false)
	r.state(t, "still there", "go.back", true)
	r.state(t, "still there", "go.side", true)
}

// Two last jobs judged at the same moment close what is fixed, once, and
// nothing else.
func TestSeparateJobs_JudgedTogether(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	for round := range 5 {
		first := 2001 + 2*round
		r.alone(t, first, "1", jobFront)
		r.alone(t, first, "1", jobBack)
		r.state(t, fmt.Sprintf("round %d", round), "go.front", true)
		before := r.moves(t, "go.front")
		one, two := r.open(t, "develop", first+1, ""), r.open(t, "develop", first+1, "")
		r.part(t, one, "")
		r.part(t, two, "", jobBack)
		var wg sync.WaitGroup
		for _, j := range []job{one, two} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, v := r.post("/api/v1/ci/runs/"+j.id+"/evaluate", j.tok, nil); resp.StatusCode != http.StatusOK {
					t.Errorf("evaluate: %d %v", resp.StatusCode, v)
				}
			}()
		}
		wg.Wait()
		r.state(t, fmt.Sprintf("round %d, fixed", round), "go.front", false)
		r.state(t, fmt.Sprintf("round %d, still there", round), "go.back", true)
		if n := r.moves(t, "go.front") - before; n != 1 {
			t.Errorf("round %d: %d status changes for one fix, want 1", round, n)
		}
	}
	if n := r.moves(t, "go.back"); n != 0 {
		t.Errorf("go.back changed its status %d times while it was in the code", n)
	}
}

// What a run of the pipeline closed, another run of it reopens, also when its
// report was made before the close.
func TestSeparateJobs_LateReport(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	made := time.Now().UTC()
	slow := r.open(t, "develop", 2002, "")
	r.alone(t, 2002, "1", jobBack)
	r.partOf(t, slow, toolWith("1.0.0", ""), made, jobFront)
	r.judge(t, slow)
	r.state(t, "reported by the slower job", "go.front", true)
	r.state(t, "reported by the quicker job", "go.back", true)
}

// The rows of a protected branch follow the same rule.
func TestSeparateJobs_ProtectedBranch(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.whole(t, "release", 2001, "", jobFirst)
	r.exec(t, `UPDATE repository_branches SET is_protected = true WHERE repository_id = $1 AND name = 'release'`, r.repo.String())
	pipeline := func(number int, front, back []ctis.Finding) {
		t.Helper()
		for _, f := range [][]ctis.Finding{front, back} {
			j := r.open(t, "release", number, "")
			r.part(t, j, "", f...)
			r.judge(t, j)
		}
	}
	row := func(when, rule, want string) {
		t.Helper()
		if s := r.branchRow(t, "release", rule); s != want {
			t.Errorf("%s: %s on the protected branch is %s, want %s", when, rule, s, want)
		}
	}
	for n := 2002; n <= 2003; n++ {
		pipeline(n, []ctis.Finding{jobFront}, []ctis.Finding{jobBack})
		row(fmt.Sprint(n), "go.front", "open")
		row(fmt.Sprint(n), "go.back", "open")
	}
	pipeline(2004, nil, []ctis.Finding{jobBack})
	row("fixed in front", "go.front", "auto_fixed")
	row("fixed in front", "go.back", "open")
}

// labRig is a repository of a GitLab project: its token has no attempt, only
// another job id when a job runs again.
type labRig struct {
	*defaultRig
	aud string
	job int
}

func newLabRig(t *testing.T) *labRig {
	t.Helper()
	ci := newCIRigWith(t, cirunapp.Config{WebBaseURL: "https://console.example"}, func(d *cirunapp.Deps) {
		d.Ingester.(*ingest.Service).SetClosureSettings(autoClosing{})
	})
	r := &labRig{defaultRig: &defaultRig{ciRuleRig: &ciRuleRig{providerRig: &providerRig{ciRig: ci}}}}
	r.aud = ci.trust(ci.tenant, cirun.Rules{Owners: []string{"acme"}}).Audience
	j := r.openLab(t, 1000)
	name := strings.ToLower(strings.TrimPrefix(ci.idp.url, "https://")) + "/acme/api"
	rep := ciReport(name, jobFirst)
	rep.Metadata.CoverageType, rep.Tool = ctis.CoverageFull, toolWith("1.0.0", "")
	if resp, up := r.upload(j.id, j.tok, rep); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, up)
	}
	r.judge(t, j)
	if err := r.db.QueryRowContext(t.Context(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = $2`, r.tenant.String(), name).Scan(&r.repo); err != nil {
		t.Fatal(err)
	}
	r.exec(t, `UPDATE repository_branches SET is_default = (name = 'develop'), default_source = CASE WHEN name = 'develop' THEN 'provider' END WHERE repository_id = $1`, r.repo.String())
	return r
}

func (r *labRig) openLab(t *testing.T, pipeline int) job {
	t.Helper()
	r.job++
	return opened(t)(r.exchange(r.tenant, r.ciRig.idp.token(t, r.aud, "acme/api", "develop", fmt.Sprintf("%040d", pipeline),
		map[string]any{"pipeline_id": fmt.Sprint(pipeline), "job_id": fmt.Sprint(9000 + r.job)})))
}

func (r *labRig) lab(t *testing.T, pipeline int, f ...ctis.Finding) {
	t.Helper()
	j := r.openLab(t, pipeline)
	r.part(t, j, "", f...)
	r.judge(t, j)
}

// A job run again before the other one ends changes nothing in the end.
func TestSeparateJobs_RunAgainBeforeTheOther(t *testing.T) {
	r := newLabRig(t)
	r.lab(t, 2001, jobFront)
	r.lab(t, 2001, jobBack)
	r.lab(t, 2002, jobFront)
	r.lab(t, 2002, jobFront)
	r.lab(t, 2002, jobBack)
	r.state(t, "reported by the second job", "go.back", true)
	r.state(t, "reported by the first job", "go.front", true)
}

// While a scan of the kind failed in the pipeline nothing closes; the next
// whole pipeline does.
func TestSeparateJobs_FailedFirstTry(t *testing.T) {
	r := newLabRig(t)
	r.lab(t, 2001, jobFront)
	r.lab(t, 2001, jobBack)
	r.failed(t, r.openLab(t, 2002))
	r.lab(t, 2002, jobFront)
	r.lab(t, 2002)
	r.kept(t, "both jobs clean, after a failed try", "go.back", "present", 0)
	r.lab(t, 2003, jobFront)
	r.lab(t, 2003)
	r.state(t, "both jobs clean", "go.back", false)
	r.state(t, "still there", "go.front", true)
}

// What a failed job names decides whether it could have been the missing one.
func TestSeparateJobs_WhatFailed(t *testing.T) {
	for _, c := range []struct {
		name   string
		body   map[string]any
		closes bool
	}{
		{"the same kind", map[string]any{"scan_failures": 1, "capabilities": []map[string]any{{"name": "sast", "tool": "semgrep", "state": "failed"}}}, false},
		{"another kind", map[string]any{"scan_failures": 1, "capabilities": []map[string]any{{"name": "sca", "tool": "trivy", "state": "failed"}}}, true},
		{"nothing named", map[string]any{"scan_failures": 1}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDefaultRig(t, "develop", "develop", jobFirst)
			r.alone(t, 2001, "1", jobFront)
			r.alone(t, 2001, "1", jobBack)
			j := r.open(t, "develop", 2002, "")
			if resp, v := r.post("/api/v1/ci/runs/"+j.id+"/evaluate", j.tok, c.body); resp.StatusCode != http.StatusOK {
				t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
			}
			r.alone(t, 2002, "1", jobFront)
			r.alone(t, 2002, "1")
			r.state(t, "not reported, two clean runs and a failed one", "go.back", !c.closes)
		})
	}
}

// A job still running beside the last run of the tool holds nothing back.
func TestSeparateJobs_AnotherStillRuns(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	r.alone(t, 2001, "1", jobBack)
	r.open(t, "develop", 2002, "")
	r.alone(t, 2002, "1")
	r.alone(t, 2002, "1", jobBack)
	r.state(t, "fixed, both jobs of the tool ran", "go.front", false)
	r.state(t, "still there", "go.back", true)
}

// A green job run again by hand raises the number: what is fixed right after
// stays open, marked, until a person decides. Nothing else waits.
func TestSeparateJobs_GreenJobRunAgain(t *testing.T) {
	t.Run("a job that reports something", func(t *testing.T) {
		r := newLabRig(t)
		r.lab(t, 2001, jobFront)
		r.lab(t, 2001, jobBack)
		r.lab(t, 2002, jobFront)
		r.lab(t, 2002, jobBack)
		r.lab(t, 2002, jobFront)
		r.lab(t, 2003)
		r.lab(t, 2003, jobBack)
		r.kept(t, "the first pipeline without it", "go.front", "present", 0)
		r.state(t, "still there", "go.back", true)
		r.lab(t, 2004)
		r.lab(t, 2004)
		r.kept(t, "the second pipeline without it", "go.front", "stale", 1)
		r.state(t, "last reported by two runs, both ran", "go.back", false)
	})
	t.Run("a job that reports nothing", func(t *testing.T) {
		r := newLabRig(t)
		r.lab(t, 2001, jobFront)
		r.lab(t, 2001)
		r.lab(t, 2002, jobFront)
		r.lab(t, 2002)
		r.lab(t, 2002)
		for n := 2003; n <= 2005; n++ {
			r.lab(t, n)
			r.lab(t, n)
		}
		r.kept(t, "three pipelines without it", "go.front", "stale", 1)
	})
}

// A quiet job run again does not stand in for the one that failed.
func TestSeparateJobs_RunAgainBesideAFailedOne(t *testing.T) {
	r := newLabRig(t)
	r.lab(t, 2001, jobFront)
	r.lab(t, 2001, jobBack)
	r.lab(t, 2002)
	r.failed(t, r.openLab(t, 2002))
	r.lab(t, 2002)
	r.state(t, "its job failed", "go.back", true)
	r.lab(t, 2003)
	r.lab(t, 2003, jobBack)
	r.state(t, "fixed in front", "go.front", false)
	r.state(t, "still there", "go.back", true)
}

// A job added while the old one fails closes what only the old one sees; its
// next report brings it back.
func TestSeparateJobs_AddedWhileTheOldFails(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	r.failed(t, r.open(t, "develop", 2002, ""))
	r.alone(t, 2002, "1")
	r.alone(t, 2003, "1", jobFront)
	r.alone(t, 2003, "1")
	r.state(t, "reported again", "go.front", true)
	r.alone(t, 2004, "1")
	r.state(t, "one of the two jobs", "go.front", true)

	// With two jobs before, its failure stops the closing.
	r.failed(t, r.open(t, "develop", 2005, ""))
	r.alone(t, 2005, "1")
	r.alone(t, 2005, "1")
	r.state(t, "it failed beside two clean runs", "go.front", true)
}

// The jobs that never find anything do not stand in for the one that is gone.
func TestSeparateJobs_QuietJobsStay(t *testing.T) {
	r := newLabRig(t)
	r.lab(t, 2001, jobFront)
	r.lab(t, 2001)
	r.lab(t, 2001)
	r.lab(t, 2002)
	r.lab(t, 2002)
	r.kept(t, "the first pipeline without its job", "go.front", "present", 0)
	r.lab(t, 2003)
	r.lab(t, 2003)
	r.kept(t, "the second pipeline without its job", "go.front", "stale", 1)
	r.lab(t, 2004)
	r.lab(t, 2004)
	r.lab(t, 2004)
	r.state(t, "fixed, all three ran", "go.front", false)
}

// A job added to the pipeline is not the one that reported.
func TestSeparateJobs_OneAdded(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	r.alone(t, 2001, "1", jobFront)
	r.alone(t, 2002, "1", jobFront)
	r.alone(t, 2002, "1")
	r.state(t, "not reported by the new job", "go.front", true)
	r.alone(t, 2003, "1")
	r.state(t, "the new job ended first", "go.front", true)
	r.alone(t, 2003, "1")
	r.state(t, "fixed, both ran", "go.front", false)
}

// With one job per tool nothing changes: every status, mark and timeline line
// of this history is what it was before jobs were counted.
func TestSeparateJobs_OneJobAsBefore(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", jobFirst)
	step := 0
	run := func(tool *ctis.Tool, attempt string, f ...ctis.Finding) {
		t.Helper()
		j := r.openAttempt(t, "develop", 2001+step, "", attempt)
		r.partOf(t, j, tool, time.Now().UTC(), f...)
		r.judge(t, j)
		step++
	}
	plain, named, other, newer := toolWith("1.0.0", ""), toolWith("1.0.0", rulesA), toolWith("1.0.0", rulesB), toolWith("2.0.0", "")
	run(plain, "1", jobFront, jobBack, jobSide)
	run(plain, "1", jobFront, jobBack)
	run(plain, "1", jobFront, jobBack, jobSide)
	r.failed(t, r.open(t, "develop", 2001+step, ""))
	step++
	run(newer, "1", jobFront)
	run(newer, "1", jobFront)
	run(newer, "1", jobFront, jobBack)
	run(newer, "1", jobFront)
	run(named, "1", jobSide)
	run(named, "2", jobSide)
	run(other, "1")
	run(named, "1", jobFront)
	run(named, "1")
	one := r.share(t, 2001+step, "1")
	r.part(t, one, rulesA, jobBack)
	r.judge(t, one)
	step++
	run(named, "1")

	rows, err := r.db.QueryContext(t.Context(), `SELECT f.rule_id || ' ' || f.status || ' ' || f.observation_state || ' ' || (SELECT string_agg(o.status, ',') FROM finding_branch_occurrences o WHERE o.finding_id = f.id)
			|| COALESCE((SELECT string_agg(E'\n  ' || a.activity_type || ' ' || COALESCE(a.changes->>'old_status', '') || '>' || COALESCE(a.changes->>'new_status', '')
				|| ' ' || COALESCE(a.changes->>'reason', '') || ' ' || COALESCE(a.message, ''), '' ORDER BY a.created_at, a.id) FROM finding_activities a WHERE a.finding_id = f.id), '')
		FROM findings f WHERE f.tenant_id = $1 ORDER BY f.rule_id`, r.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/one_job_history.txt")
	if err != nil {
		t.Fatal(err)
	}
	if h := strings.Join(got, "\n") + "\n"; h != string(want) {
		t.Errorf("history with one job per tool:\n%s\nwant:\n%s", h, want)
	}
}
