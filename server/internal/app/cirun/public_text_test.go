package cirun

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Words that must not reach a place strangers can read.
var oldDetails = []string{"OLD-SECRET", "deploy/prod.env", "OLD-SQLI", "db/old.go", "rule.old", "REASON-TEXT"}

// publicTextVerdict judges, with the real gate, a run that reports a problem
// and a secret of its own and a problem and a secret that were there before.
func publicTextVerdict(t *testing.T, known, defaultBranch bool, change func(*cirun.GatePolicy)) *Verdict {
	t.Helper()
	f := func(fp, title, typ, path string) cirun.RunFinding {
		source, kind := "sast", ""
		if typ == "secret" {
			source, kind = "secret", "aws_access_key"
		}
		return cirun.RunFinding{ID: shared.NewID(), Fingerprint: fp, Title: title, Severity: "high", FindingType: typ, Source: source,
			SecretType: kind, RuleID: map[bool]string{true: "rule.old", false: "rule.new"}[strings.HasPrefix(title, "OLD")],
			FilePath: path, StartLine: 7, Status: "new"}
	}
	p := cirun.DefaultGatePolicy()
	if change != nil {
		change(&p)
	}
	in := cirun.GateInput{Policy: p, PolicySource: "default", BaselineKnown: known, BaselineBranch: "main", DefaultBranch: defaultBranch, Now: time.Now(),
		Findings: []cirun.RunFinding{f("os", "OLD-SECRET", "secret", "deploy/prod.env"), f("ov", "OLD-SQLI", "vulnerability", "db/old.go"),
			f("ns", "NEW-SECRET AKIAIOSFODNN7EXAMPLE", "secret", "deploy/new.env"), f("nv", "NEW-SQLI", "vulnerability", "db/new.go")}}
	if known {
		in.NewFingerprints = map[string]bool{"ns": true, "nv": true}
	}
	return &Verdict{GateVerdict: cirun.Evaluate(in), Links: VerdictLinks{Run: "https://console.example/run", Findings: "https://console.example/findings"}}
}

func publicTextRun(t *testing.T, tenant shared.ID, v *Verdict, pr string) cirun.Run {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	pid := shared.NewID()
	return cirun.Run{ID: shared.NewID(), TenantID: tenant, Provider: cirun.ProviderGitHub, Repository: "github.com/acme/api", PullRequest: pr,
		CommitSHA: "merge1", CommitVerified: true, PipelineID: &pid, VerdictDetail: b, IsDefaultBranch: pr == ""}
}

// postGitHub posts the run and returns everything that reached GitHub.
func postGitHub(t *testing.T, run cirun.Run, visibilityNow string) string {
	t.Helper()
	p := &fakePoster{}
	p.pr.MergeCommitSHA, p.pr.Head.SHA, p.pr.State = "merge1", "head1", "open"
	p.pr.Base.Repo.Visibility = visibilityNow
	j := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: run.TenantID}, p, "https://console.example", nil)
	if st, detail := j.decorate(context.Background(), &run); st != cirun.DecorationPosted {
		t.Fatalf("not posted: %s %s", st, detail)
	}
	b, err := json.Marshal(p.checks)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n" + strings.Join(p.comments, "\n")
}

func wantNone(t *testing.T, where, got string, words ...string) {
	t.Helper()
	plain := strings.ReplaceAll(got, `\`, "")
	for _, w := range words {
		if strings.Contains(plain, w) {
			t.Errorf("%s shows %q:\n%s", where, w, got)
		}
	}
}

func wantAll(t *testing.T, where, got string, words ...string) {
	t.Helper()
	plain := strings.ReplaceAll(got, `\`, "")
	for _, w := range words {
		if !strings.Contains(plain, w) {
			t.Errorf("%s does not show %q:\n%s", where, w, got)
		}
	}
}

// What strangers can read about a public repository: only the problems a pull
// request adds, a secret by its kind and place, and a link to the rest.
func TestPublicRepositoryPosts(t *testing.T) {
	tenant := shared.NewID()
	all := func(p *cirun.GatePolicy) { p.NewFindingsOnly = false }
	cases := []struct {
		name       string
		known      bool
		policy     func(*cirun.GatePolicy)
		pr         string
		token, now string
		details    bool // the pull request's own problems are listed
		publicText bool
	}{
		{"public pull request", true, nil, "7", "public", "public", true, true},
		{"public, all problems judged", true, all, "7", "public", "public", true, true},
		{"public, target never scanned", false, nil, "7", "public", "public", false, true},
		{"public since the run", true, nil, "7", "private", "public", true, true},
		{"visibility unknown", true, nil, "7", "", "", true, true},
		{"only the token knows: public", true, nil, "7", "public", "", true, true},
		{"public default branch", true, all, "", "public", "", false, true},
		{"private pull request", true, all, "7", "private", "private", true, false},
		{"internal pull request", true, all, "7", "internal", "internal", true, false},
		{"private, only the token knows", true, all, "7", "private", "", true, false},
		{"private default branch", true, all, "", "private", "", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := publicTextVerdict(t, c.known, c.pr == "", c.policy)
			run := publicTextRun(t, tenant, v, c.pr)
			run.Visibility = c.token
			got := postGitHub(t, run, c.now)
			if !c.publicText {
				wantAll(t, "private", got, "deploy/prod.env", "OLD-SQLI", "db/old.go", "NEW-SQLI", "db/new.go")
				return
			}
			wantNone(t, "public", got, oldDetails...)
			wantNone(t, "public", got, "AKIAIOSFODNN7EXAMPLE")
			wantAll(t, "public", got, "https://console.example/ci-cd?org="+tenant.String())
			own := []string{"NEW-SQLI", "db/new.go", "AWS access key", "deploy/new.env"}
			if c.details {
				wantAll(t, "public", got, own...)
			} else {
				wantNone(t, "public", got, own...)
			}
		})
	}
}

// A private repository's comment keeps every detail of what the change adds;
// what was there before is a number while only new problems are judged.
func TestPrivateRepositoryCommentUnchanged(t *testing.T) {
	v := publicTextVerdict(t, true, false, nil)
	run := publicTextRun(t, shared.NewID(), v, "7")
	const fix = "\\\n  Fix: revoke it now, then use a new one from your secret store. Deleting the line is not enough.\n"
	const want = `
### OpenCTEM: 2 new problems, 2 must be fixed

Commit ` + "`merge1`, compared with `main`" + `.

#### Must be fixed

- **High\: Secret in the code\: AWS access key** ` + "`deploy/new.env:7`" + fix +
		`- **High\: NEW\-SQLI** ` + "`db/new.go:7`" + `

2 older problems on ` + "`main`" + ` are not part of this change.

Wrong or needs more time? Open the problem and say so there.
[See the full run](`
	for _, visibility := range []string{"private", "internal"} {
		run.Visibility = visibility
		if got := postGitHub(t, run, visibility); !strings.Contains(got, want) {
			t.Fatalf("%s comment changed:\n%s\nwant:\n%s", visibility, got, want)
		}
	}
}

// An exception's reason is written for the organization, not for strangers.
func TestPublicRepositoryHidesExceptionReason(t *testing.T) {
	v := publicTextVerdict(t, true, false, nil)
	v.Reasons = append(v.Reasons, cirun.GateReason{Code: cirun.ReasonOverride, Message: "break-glass by an administrator until tomorrow: REASON-TEXT"})
	v.Override = &cirun.GateOverrideView{ID: "o", Reason: "REASON-TEXT", ExpiresAt: time.Now()}
	run := publicTextRun(t, shared.NewID(), v, "7")
	run.Visibility = "public"
	wantNone(t, "comment", postGitHub(t, run, "public"), "REASON-TEXT")
	b, _ := json.Marshal(JobVerdict(&run, v))
	wantNone(t, "job verdict", string(b), "REASON-TEXT")
}

// GitLab: the merge request note and the commit status.
func TestPublicGitLabProject(t *testing.T) {
	tenant := shared.NewID()
	for _, c := range []struct {
		token string
		now   string
		clear bool
	}{{"public", "public", false}, {"private", "public", false}, {"", "", false}, {"private", "private", true}, {"internal", "internal", true}} {
		all := func(p *cirun.GatePolicy) { p.NewFindingsOnly = false }
		run := publicTextRun(t, tenant, publicTextVerdict(t, true, false, all), "7")
		run.Provider, run.Issuer, run.Repository, run.Visibility = cirun.ProviderGitLab, "https://gitlab.example.com", "gitlab.example.com/acme/api", c.token
		api := &fakeGitLabAPI{mrSHA: "merge1", mrState: "opened", visibility: c.now}
		j := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: tenant}, nil, "https://console.example", nil)
		j.SetGitLab(fakeGitLabClients{tenant: tenant, api: api})
		if st, detail := j.decorate(context.Background(), &run); st != cirun.DecorationPosted {
			t.Fatalf("not posted: %s %s", st, detail)
		}
		got := strings.Join(api.bodies, "\n")
		wantAll(t, "note", got, "NEW-SQLI")
		if c.clear {
			wantAll(t, "private note", got, "OLD-SQLI", "deploy/prod.env")
			continue
		}
		wantNone(t, "public note", got, oldDetails...)
	}
}

// The job of a public repository gets the same decision, reasons by code and
// counts, so its exit code cannot change; the details stay behind the link.
func TestJobVerdictOfAPublicRepository(t *testing.T) {
	for _, policy := range []func(*cirun.GatePolicy){nil, func(p *cirun.GatePolicy) { p.NewFindingsOnly = false }, func(p *cirun.GatePolicy) { p.Mode = cirun.ModeWarn }} {
		v := publicTextVerdict(t, true, false, policy)
		run := publicTextRun(t, shared.NewID(), v, "7")
		before, _ := json.Marshal(v)
		for _, visibility := range []string{"public", ""} {
			run.Visibility = visibility
			got := JobVerdict(&run, v)
			if got.Verdict != v.Verdict || got.WouldFail != v.WouldFail || got.Summary != v.Summary || got.Links != v.Links || len(got.Reasons) != len(v.Reasons) {
				t.Fatalf("decision changed: %+v, want %+v", got.GateVerdict, v.GateVerdict)
			}
			for i := range got.Reasons {
				if got.Reasons[i].Code != v.Reasons[i].Code || got.Reasons[i].Mode != v.Reasons[i].Mode {
					t.Fatalf("reason %d changed: %+v", i, got.Reasons[i])
				}
			}
			b, _ := json.Marshal(got)
			wantNone(t, "job verdict", string(b), oldDetails...)
			wantNone(t, "job verdict", string(b), "AKIAIOSFODNN7EXAMPLE")
			wantAll(t, "job verdict", string(b), "NEW-SQLI", "db/new.go")
		}
		if after, _ := json.Marshal(v); string(after) != string(before) {
			t.Fatal("the stored verdict was changed")
		}
		run.Visibility = "private"
		private := JobVerdict(&run, v)
		private.Markdown = ""
		// A private job gets everything but the value of a secret.
		want := *v
		want.Reasons = slices.Clone(v.Reasons)
		for i := range want.Reasons {
			r := &want.Reasons[i]
			r.Title, r.Message, r.Fix = safetext.RedactSecrets(r.Title), safetext.RedactSecrets(r.Message), safetext.RedactSecrets(r.Fix)
		}
		expected, _ := json.Marshal(want)
		if b, _ := json.Marshal(private); string(b) != string(expected) || strings.Contains(string(b), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatal("a private repository's verdict changed")
		}
	}
}

// The visibility comes from the signed token.
func TestClaimsVisibility(t *testing.T) {
	if c := cirun.ParseGitHubClaims(map[string]any{"repository_visibility": "internal"}); c.Visibility != "internal" {
		t.Errorf("GitHub: %q", c.Visibility)
	}
	if c := cirun.ParseGitLabClaims(map[string]any{"project_visibility": "public"}); c.Visibility != "public" {
		t.Errorf("GitLab: %q", c.Visibility)
	}
	if c := cirun.ParseGitHubClaims(map[string]any{"repository_visibility": "something"}); c.Visibility != "" {
		t.Errorf("an unknown value is kept: %q", c.Visibility)
	}
}

// repostRepo records which repositories' older comments were queued.
type repostRepo struct {
	fakeDecorationRepo
	queued *[]shared.ID
}

func (r repostRepo) RepostAsPublic(_ context.Context, _, assetID, _ shared.ID) (int, error) {
	*r.queued = append(*r.queued, assetID)
	return 1, nil
}

// A repository that became public gets its older comments rewritten: the
// comment only, on an open pull request, also when it has newer commits.
func TestRepositoryBecomesPublic(t *testing.T) {
	tenant := shared.NewID()
	post := func(run cirun.Run, now, head, state string) (*fakePoster, []shared.ID, string) {
		t.Helper()
		p, queued := &fakePoster{}, []shared.ID{}
		p.pr.MergeCommitSHA, p.pr.Head.SHA, p.pr.State, p.pr.Base.Repo.Visibility = "m-"+head, head, state, now
		j := NewDecorationJob(repostRepo{queued: &queued}, fakeInstalls{tenant: tenant}, p, "https://console.example", nil)
		st, _ := j.decorate(context.Background(), &run)
		return p, queued, st
	}
	run := publicTextRun(t, tenant, publicTextVerdict(t, true, false, nil), "7")
	run.RepositoryAssetID, run.Visibility = shared.NewID(), "private"

	if _, queued, _ := post(run, "public", "merge1", "open"); len(queued) != 1 || queued[0] != run.RepositoryAssetID {
		t.Fatalf("older comments not queued: %v", queued)
	}
	for _, now := range []string{"private", "internal"} {
		if _, queued, _ := post(run, now, "merge1", "open"); len(queued) != 0 {
			t.Fatalf("queued for a repository that is %s", now)
		}
	}
	unknown := run
	unknown.Visibility = ""
	if _, queued, _ := post(unknown, "", "merge1", "open"); len(queued) != 0 {
		t.Fatal("queued although nobody said the repository is public")
	}

	old := run
	old.Repost = true
	p, queued, st := post(old, "public", "newer-head", "open")
	if st != cirun.DecorationPosted || len(p.comments) != 1 || len(p.checks) != 0 || len(queued) != 0 {
		t.Fatalf("rewrite: %s, %d comments, %d checks, queued %v", st, len(p.comments), len(p.checks), queued)
	}
	wantNone(t, "rewritten comment", p.comments[0], oldDetails...)
	if p, _, _ := post(old, "public", "newer-head", "closed"); len(p.comments)+len(p.checks) != 0 {
		t.Fatal("a closed pull request was written to")
	}
}

// The job of a public repository learns that a result is decided, so it
// treats it as before, but not how: an accepted risk is a problem nobody
// fixed.
func TestJobUploadOfAPublicRepository(t *testing.T) {
	at := time.Now()
	res := &UploadResult{FindingsCreated: 3, KnownTotal: 2, Known: []cirun.KnownFinding{
		{Index: 0, Decision: cirun.DecisionAccepted, FindingID: "f-1", ExpiresAt: &at, URL: "https://console.example/findings/f-1"},
		{Index: 4, Decision: cirun.DecisionSuppressed, FindingID: "f-2", RuleName: "Legacy payment module", URL: "https://console.example/findings/f-2"}}}
	before, _ := json.Marshal(res)
	for _, visibility := range []string{"public", ""} {
		got := JobUpload(&cirun.Run{Visibility: visibility}, res)
		b, _ := json.Marshal(got)
		wantNone(t, "job upload", string(b), "accepted", "suppressed", "Legacy payment module", "f-1", "f-2", "expires_at")
		if len(got.Known) != 2 || got.Known[0].Index != 0 || got.Known[1].Index != 4 || got.Known[0].Decision == "" ||
			got.KnownTotal != 2 || got.FindingsCreated != 3 {
			t.Fatalf("job upload changed: %s", b)
		}
	}
	for _, visibility := range []string{"private", "internal"} {
		if b, _ := json.Marshal(JobUpload(&cirun.Run{Visibility: visibility}, res)); string(b) != string(before) {
			t.Fatalf("%s: %s", visibility, b)
		}
	}
	if after, _ := json.Marshal(res); string(after) != string(before) {
		t.Fatal("the stored result was changed")
	}
	if JobUpload(&cirun.Run{}, nil) != nil {
		t.Fatal("an upload without a result got one")
	}
}

// newerRepo says how posting a newer run of the pull request went.
type newerRepo struct {
	fakeDecorationRepo
	state string
	err   error
}

func (r newerRepo) NewerCommentState(context.Context, *cirun.Run) (string, error) {
	return r.state, r.err
}

// A comment queued for rewriting is left alone when a newer run of the pull
// request wrote it meanwhile, and waits while one is writing it.
func TestRepostNeverOverwritesANewerVerdict(t *testing.T) {
	tenant := shared.NewID()
	for _, provider := range []cirun.Provider{cirun.ProviderGitHub, cirun.ProviderGitLab} {
		for _, tc := range []struct {
			name, newer string
			err         error
			repost      bool
			want        string
			comments    int
		}{
			{"no newer comment", "", nil, true, cirun.DecorationPosted, 1},
			{"a newer run was posted", cirun.DecorationPosted, nil, true, cirun.DecorationPosted, 0},
			{"a newer run is being posted", cirun.DecorationPosting, nil, true, cirun.DecorationRetry, 0},
			{"the database does not answer", "", errors.New("down"), true, cirun.DecorationRetry, 0},
			{"a run posted for the first time", cirun.DecorationPosted, nil, false, cirun.DecorationPosted, 1},
		} {
			t.Run(string(provider)+"/"+tc.name, func(t *testing.T) {
				run := publicTextRun(t, tenant, publicTextVerdict(t, true, false, nil), "7")
				run.Visibility, run.Repost = "public", tc.repost
				p := &fakePoster{}
				p.pr.MergeCommitSHA, p.pr.Head.SHA, p.pr.State, p.pr.Base.Repo.Visibility = "merge1", "head1", "open", "public"
				api := &fakeGitLabAPI{mrSHA: "merge1", mrState: "opened", visibility: "public"}
				j := NewDecorationJob(newerRepo{state: tc.newer, err: tc.err}, fakeInstalls{tenant: tenant}, p, "https://console.example", nil)
				j.SetGitLab(fakeGitLabClients{tenant: tenant, api: api})
				if provider == cirun.ProviderGitLab {
					run.Provider, run.Issuer, run.Repository = provider, "https://gitlab.example.com", "gitlab.example.com/acme/api"
				}
				st, detail := j.decorate(context.Background(), &run)
				if n := len(p.comments) + len(api.notes); st != tc.want || n != tc.comments {
					t.Fatalf("%s (%s), %d comments, want %s and %d", st, detail, n, tc.want, tc.comments)
				}
			})
		}
	}
}

// The reader is told the truth: a repository nobody named public or private
// is not called public.
func TestWithheldTextWhenTheVisibilityIsUnknown(t *testing.T) {
	tenant := shared.NewID()
	run := publicTextRun(t, tenant, publicTextVerdict(t, true, false, nil), "7")
	for token, want := range map[string]string{"": "not known", "public": "is public"} {
		run.Visibility = token
		v := publicTextVerdict(t, true, false, nil)
		b, _ := json.Marshal(JobVerdict(&run, v))
		wantAll(t, "job verdict "+token, string(b), want)
		wantAll(t, "comment "+token, postGitHub(t, run, ""), want)
		if token == "" {
			wantNone(t, "job verdict", string(b), "is public")
			wantNone(t, "comment", postGitHub(t, run, ""), "is public")
		}
	}
	run.Visibility = ""
	wantAll(t, "the code host says public", postGitHub(t, run, "public"), "is public")
}
