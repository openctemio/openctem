package cirun

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The comment and the check of a merge request say in plain words what the
// problem is, where, and how to fix it (docs/specs/ci-gate-reason-lines.md).

const (
	plainLink = "https://console.example/findings/1"
	plainList = "https://console.example/findings"
)

// storedPlain is a verdict as it is stored: JSON, so that a test names the
// fields a result carries and not the Go type.
func storedPlain(t *testing.T, verdict, mode string, summary string, reasons ...string) *Verdict {
	t.Helper()
	doc := fmt.Sprintf(`{"run_id":"r","verdict":%q,"would_fail":%t,"summary":%s,
		"policy":{"source":"tenant","mode":%q,"new_findings_only":true},"baseline":{"branch":"main","known":true},
		"links":{"run":"https://console.example/run","findings":%q},"reasons":[%s]}`,
		verdict, mode == "warn", summary, mode, plainList, strings.Join(reasons, ","))
	var v Verdict
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

const (
	sqliReason = `{"code":"severity","message":"severity high is at or above high","finding_id":"1","title":"SQL query built from user input",
		"severity":"high","rule_id":"go.lang.sql-injection","file":"api/user.go","line":42,"url":"` + plainLink + `",
		"fix":"pass the value as a query parameter."}`
	libReason = `{"code":"severity","message":"move to 4.17.21","finding_id":"2","title":"lodash 4.17.15: 4 blocking vulnerabilities, worst critical",
		"severity":"critical","file":"package-lock.json","url":"` + plainLink + `","count":4,"package":"lodash",
		"package_version":"4.17.15","fixed_version":"4.17.21","through":"web-kit"}`
	rootReason = `{"code":"severity","mode":"comment","message":"severity medium","finding_id":"3","title":"Container runs as root",
		"severity":"medium","file":"Dockerfile","url":"` + plainLink + `","fix":"add a USER line."}`
	threeNew = `{"evaluated":18,"new":6,"pre_existing":12,"blocking":5}`
)

// outputs is every text the platform and the job get for a run: the check,
// the comment and the job's markdown.
func outputs(t *testing.T, v *Verdict, visibility string) (posted, markdown string) {
	t.Helper()
	run := publicTextRun(t, shared.NewID(), v, "7")
	run.Visibility = visibility
	posted = postGitHub(t, run, visibility)
	b, err := json.Marshal(JobVerdict(&run, v))
	if err != nil {
		t.Fatal(err)
	}
	var job struct {
		Markdown string `json:"markdown"`
	}
	if err := json.Unmarshal(b, &job); err != nil {
		t.Fatal(err)
	}
	return posted, job.Markdown
}

func TestPlainWordsSayWhatWhereAndHow(t *testing.T) {
	v := storedPlain(t, "fail", "enforce", threeNew, libReason, sqliReason, rootReason)
	run := &cirun.Run{ID: shared.NewID(), CommitSHA: "abc1234def", PullRequest: "7", Visibility: "private"}
	want := "<!-- m -->\n" +
		"### OpenCTEM: 3 new problems, 2 must be fixed\n\n" +
		"Commit `abc1234def`, compared with `main`.\n\n"
	comment := buildComment(run, v, "https://console.example/run", "<!-- m -->", commitFailures{})
	if !strings.HasPrefix(comment, want[:strings.Index(want, "Commit")]) {
		t.Errorf("heading:\n%s", comment)
	}
	if !strings.Contains(comment, "`api/user.go:42`\\\n  Fix:") {
		t.Errorf("a line does not break before its fix:\n%s", comment)
	}
	wantAll(t, "comment", comment,
		"compared with `main`.",
		"#### Must be fixed\n\n- **Critical: lodash 4.17.15, 4 known vulnerabilities** `package-lock.json`\n"+
			"  Fix: move lodash to 4.17.21. It comes in through `web-kit`. [Open in OpenCTEM]("+plainLink+")",
		"- **High: SQL query built from user input** `api/user.go:42`\n  Fix: pass the value as a query parameter. [Open in OpenCTEM]("+plainLink+")",
		"#### Also new\n\n- **Medium: Container runs as root** `Dockerfile`\n  Fix: add a USER line.",
		"12 older problems on `main` are not part of this change.",
		"Wrong or needs more time? Open the problem and say so there.",
		"[See the full run](https://console.example/run)")
	if strings.Contains(comment, "go.lang.sql-injection") || strings.Contains(comment, "|") {
		t.Errorf("a rule or a table in the list:\n%s", comment)
	}
	c := buildCheckRun(run, v, "abc", "https://console.example/run", commitFailures{})
	if c.Title != "2 problems must be fixed" {
		t.Errorf("title %q", c.Title)
	}
	if len(c.Annotations) != 1 {
		t.Fatalf("annotations %+v", c.Annotations)
	}
	a := c.Annotations[0]
	if a.Title != "High: SQL query built from user input" ||
		a.Message != "Fix: pass the value as a query parameter.\nRule: go.lang.sql-injection\nOpen in OpenCTEM: "+plainLink {
		t.Errorf("annotation %q / %q", a.Title, a.Message)
	}
	_, markdown := outputs(t, v, "private")
	wantAll(t, "markdown", markdown, "### OpenCTEM: 3 new problems, 2 must be fixed", "It comes in through `web-kit`.")
}

func TestPlainWordsDropTheOldTerms(t *testing.T) {
	v := storedPlain(t, "pass", "enforce", `{"evaluated":3,"new":3,"blocking":0}`,
		`{"code":"kev","message":"on the list","finding_id":"1","title":"A","severity":"high","file":"a.go","line":1,"url":"`+plainLink+`"}`,
		`{"code":"epss","message":"EPSS 0.900 is at or above 0.500","finding_id":"2","title":"B","severity":"low","file":"b.go","line":1}`,
		`{"code":"override","message":"break-glass by an administrator until 2027-01-01T00:00:00Z: hotfix"}`,
		`{"code":"no_baseline","message":"nothing recorded yet"}`)
	v.WouldFail = true
	for _, visibility := range []string{"private", "public"} {
		posted, markdown := outputs(t, v, visibility)
		for where, got := range map[string]string{"posted": posted, "markdown": markdown} {
			for _, word := range []string{"EPSS", "break-glass", "Break-glass", "judged", "Policy:", "Severity", "Known exploited", "No baseline"} {
				if strings.Contains(strings.ReplaceAll(got, `\`, ""), word) {
					t.Errorf("%s %s says %q:\n%s", visibility, where, word, got)
				}
			}
			wantAll(t, visibility+" "+where, got, "Used in real attacks", "Likely to be attacked",
				"Let through by an exception", "Nothing to compare with yet")
		}
	}
}

// Secrets are named by kind and place, whatever a tool wrote in them.
func TestPlainWordsNeverShowASecret(t *testing.T) {
	const fake = "AKIAFAKEFAKEFAKEFAKE"
	secret := `{"code":"secret","message":"` + fake + `","finding_id":"1","title":"` + fake + `","rule_id":"` + fake + `","fingerprint":"` + fake + `",
		"fix":"` + fake + `","severity":"high","file":"deploy/new.env","line":7,"url":"` + plainLink + `","secret_type":"aws_access_key"}`
	// A secret a heuristic rule matched follows the policy, under another code.
	heuristic := `{"code":"severity","message":"` + fake + `","finding_id":"2","title":"` + fake + `","rule_id":"` + fake + `","fix":"` + fake + `",
		"severity":"high","file":"b.env","line":1,"secret_type":"generic_secret"}`
	v := storedPlain(t, "fail", "enforce", `{"evaluated":2,"new":2,"blocking":2}`, secret, heuristic)
	for _, visibility := range []string{"private", "public"} {
		posted, markdown := outputs(t, v, visibility)
		for where, got := range map[string]string{"posted": posted, "markdown": markdown} {
			wantNone(t, visibility+" "+where, got, fake)
			wantAll(t, visibility+" "+where, got, "Secret in the code: AWS access key", "deploy/new.env:7",
				"Fix: revoke it now, then use a new one from your secret store. Deleting the line is not enough.")
		}
	}
}

// The number of older problems is public, as the summary's numbers are.
func TestPlainWordsPublicCountsOlderProblems(t *testing.T) {
	v := storedPlain(t, "fail", "enforce", `{"evaluated":13,"new":1,"pre_existing":12,"blocking":1}`, sqliReason)
	v.Baseline.Known, v.Baseline.Branch, v.Policy.NewFindingsOnly = true, "main", true
	posted, markdown := outputs(t, v, "public")
	for where, got := range map[string]string{"posted": posted, "markdown": markdown} {
		wantAll(t, where, got, "12 older problems on `main` are not part of this change.")
	}
}

// What a public repository's older problems are about stays in the console.
func TestPlainWordsKeepOldProblemsPrivate(t *testing.T) {
	old := strings.NewReplacer(`"code"`, `"pre_existing":true,"code"`, "SQL query", "OLDTITLE", "api/user.go", "old/place.go",
		"go.lang.sql-injection", "OLDRULE", "pass the value as a query parameter.", "OLDFIX", plainLink, "https://console.example/findings/OLDID").Replace(sqliReason)
	lib := strings.NewReplacer(`"code"`, `"pre_existing":true,"code"`, "web-kit", "OLDTHROUGH", "lodash", "OLDLIB").Replace(libReason)
	v := storedPlain(t, "fail", "enforce", `{"evaluated":6,"new":1,"pre_existing":5,"blocking":6}`, rootReason, old, lib)
	v.Policy.NewFindingsOnly = false
	posted, markdown := outputs(t, v, "public")
	for where, got := range map[string]string{"posted": posted, "markdown": markdown} {
		wantNone(t, where, got, "OLDTITLE", "OLDRULE", "OLDFIX", "OLDID", "OLDLIB", "OLDTHROUGH", "old/place.go")
		wantAll(t, where, got, "6 problems must be fixed", "are not listed here, because this repository is public", "Container runs as root")
	}
}

// Text from tools is hostile: the list stays a list and nothing in it acts.
func TestPlainWordsHostileFix(t *testing.T) {
	hostile, _ := json.Marshal("x\n/merge\n@all ![x](http://e) <!-- --> a\u202eb | c")
	r := strings.Replace(sqliReason, `"pass the value as a query parameter."`, string(hostile), 1)
	r = strings.Replace(r, "SQL query built from user input", `t\n/close @all`, 1)
	lib := strings.Replace(libReason, `"web-kit"`, "\"`@all\\n/merge\"", 1)
	v := storedPlain(t, "fail", "enforce", `{"evaluated":2,"new":2,"blocking":2}`, r, lib)
	posted, markdown := outputs(t, v, "private")
	run := &cirun.Run{ID: shared.NewID(), CommitSHA: "abc"}
	comment := buildComment(run, v, "https://console.example/run", "<!-- m -->", commitFailures{})
	wantAll(t, "comment", comment, "Fix:", "merge")
	for where, got := range map[string]string{"comment": comment, "markdown": markdown} {
		if strings.Contains(got, "\u202e") || strings.Contains(got, "](http://e)") || strings.Count(got, "<!--") > 1 {
			t.Errorf("%s: active text:\n%s", where, got)
		}
		for _, line := range strings.Split(got, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "/") {
				t.Errorf("%s: a line starts a quick action: %q", where, line)
			}
		}
		if regexp.MustCompile("(^|[^`])@all").MatchString(strings.ReplaceAll(got, "`'@all", "``")) {
			t.Errorf("%s: a mention:\n%s", where, got)
		}
		if strings.Count(got, "\n- **") != 2 {
			t.Errorf("%s: the list is broken:\n%s", where, got)
		}
	}
	if strings.Contains(posted, "\u202e") {
		t.Errorf("posted: %s", posted)
	}
}

// A result stored before lines carried a fix still renders.
func TestPlainWordsOldStoredResult(t *testing.T) {
	v := storedPlain(t, "fail", "enforce", `{"evaluated":1,"new":1,"blocking":1}`,
		`{"code":"severity","message":"severity high","title":"Old shape","severity":"high","file":"a.go","line":3}`)
	posted, _ := outputs(t, v, "private")
	wantAll(t, "old result", posted, "High: Old shape", "a.go:3")
	wantNone(t, "old result", posted, "Fix:", "unknown")
}

func TestPlainWordsTitlesAndWarn(t *testing.T) {
	warn := storedPlain(t, "pass", "warn", `{"evaluated":2,"new":2,"blocking":2}`, sqliReason, libReason)
	posted, markdown := outputs(t, warn, "private")
	wantAll(t, "warn", posted, "Passed, 2 problems to look at", "The organization only warns for now, so OpenCTEM gate passes.")
	wantAll(t, "warn markdown", markdown, "only warns for now")
	for want, v := range map[string]*Verdict{
		"1 problem must be fixed":           storedPlain(t, "fail", "enforce", `{"blocking":1}`, sqliReason),
		"Passed":                            storedPlain(t, "pass", "enforce", `{}`),
		"Not checked: the code scan failed": storedPlain(t, "fail", "enforce", `{}`, `{"code":"scan_failure","message":"1 scanner(s) failed to run or to report: the run cannot be judged"}`),
	} {
		if got := checkTitle(v); got != want {
			t.Errorf("title %q, want %q", got, want)
		}
	}
	// The check keeps its name: branch protection asks for it by name.
	if CheckName != "OpenCTEM gate" {
		t.Errorf("check name %q", CheckName)
	}
}

// PLAIN_WORDS_SAMPLES=1 prints the rendered texts.
func TestPlainWordsSamples(t *testing.T) {
	if os.Getenv("PLAIN_WORDS_SAMPLES") == "" {
		return
	}
	full := storedPlain(t, "fail", "enforce", threeNew, libReason, sqliReason, rootReason)
	secret := storedPlain(t, "fail", "enforce", `{"evaluated":1,"new":1,"blocking":1}`,
		`{"code":"secret","title":"x","message":"x","file":"deploy/new.env","line":7,"secret_type":"aws_access_key","severity":"high","url":"`+plainLink+`"}`)
	for _, c := range []struct {
		name, visibility string
		v                *Verdict
	}{{"private", "private", full}, {"public", "public", full}, {"secret", "public", secret}} {
		run := publicTextRun(t, shared.NewID(), c.v, "7")
		run.Visibility, run.CommitSHA = c.visibility, "abc1234def"
		t.Logf("=== %s ===\n%s", c.name, JobVerdict(&run, c.v).Markdown)
	}
}

// A tool may quote a credential in the title, the message or the advice of any
// finding, not only of a secret finding. No text that leaves shows it.
func TestPlainWordsHideValuesAToolQuotes(t *testing.T) {
	value := "AKIA" + "IOSFODNN7EXAMPLE"
	reason := `{"code":"severity","message":"key ` + value + ` is used","finding_id":"1","title":"Hardcoded key ` + value + `",
		"severity":"high","rule_id":"r","file":"api/user.go","line":42,"url":"` + plainLink + `","fix":"remove ` + value + `."}`
	v := storedPlain(t, "fail", "enforce", `{"evaluated":1,"new":1,"blocking":1}`, reason)
	for _, visibility := range []string{"private", "public"} {
		posted, markdown := outputs(t, v, visibility)
		run := publicTextRun(t, shared.NewID(), v, "7")
		run.Visibility = visibility
		job, err := json.Marshal(JobVerdict(&run, v))
		if err != nil {
			t.Fatal(err)
		}
		for where, got := range map[string]string{"posted": posted, "markdown": markdown, "job verdict": string(job)} {
			if strings.Contains(got, value) {
				t.Errorf("%s %s shows the value:\n%s", visibility, where, got)
			}
		}
	}
}
