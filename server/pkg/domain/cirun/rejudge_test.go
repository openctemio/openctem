package cirun

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const rjIssuer = "https://gitlab.example.test"

// A GitLab merge request pipeline: the token names the source branch.
func rjGitLabMR() Claims {
	c := ParseGitLabClaims(map[string]any{
		"iss": rjIssuer, "jti": "j1", "project_path": "example/ci-lab", "project_id": "7",
		"ref": "feature/PROJ-7-template-mr", "ref_type": "branch", "sha": "abc123",
		"pipeline_source": "merge_request_event", "ci_config_ref_uri": "gitlab.example.test/example/ci-lab//.gitlab-ci.yml@refs/heads/feature/PROJ-7-template-mr",
	})
	c.Audience = "aud-1"
	return c
}

func rjConfig(rules Rules) TrustConfig {
	return TrustConfig{ID: shared.NewID(), Name: "lab", Provider: ProviderGitLab, Issuer: rjIssuer,
		Audience: "aud-1", Enabled: true, Rules: rules}
}

// rjRefusal is the record the exchange writes for c refused by cfg; legacy
// leaves out the kept claims, as records written before they were kept.
func rjRefusal(c Claims, cfg TrustConfig, code string, legacy bool) TokenRefusal {
	t := TokenRefusal{Repository: c.Repository, Provider: string(c.Provider), Ref: c.Ref, Event: c.Event,
		Reasons: []string{code}, Issuer: c.Issuer, Owner: c.Owner(), Environment: c.Environment,
		WorkflowDefinition: c.WorkflowDefinition(),
		Configs:            []RefusalConfig{{ID: cfg.ID.String(), Name: cfg.Name, Code: code}}}
	if !legacy {
		kept := NewRefusedClaims(c)
		t.Claims = &kept
	}
	return t
}

func TestRejudgeRefusal(t *testing.T) {
	now := time.Now()
	mr := rjGitLabMR()
	if r := (Rules{Refs: []string{"main"}}).Admit(mr); r == nil || r.Code != RefuseRef {
		t.Fatalf("setup: the merge request job must be refused by refs: %v", r)
	}
	for _, legacy := range []bool{false, true} {
		name := map[bool]string{false: "kept claims", true: "old record"}[legacy]
		t.Run(name, func(t *testing.T) {
			cfg := rjConfig(Rules{Refs: []string{"main"}})
			rec := rjRefusal(mr, cfg, RefuseRef, legacy)

			// The rule changed to admit feature branches: allowed now, by feature/*.
			cfg.Rules.Refs = []string{"main", "feature/*"}
			got := RejudgeRefusal(rec, []TrustConfig{cfg}, now)
			if got.State != RejudgeAdmitted || got.Rule != "refs" || got.Value != "feature/*" ||
				got.ConfigID != cfg.ID.String() || got.ConfigName != "lab" {
				t.Fatalf("after the rule change: %+v", got)
			}

			// Unchanged rules: still refused. An old record kept the ref, so
			// its refusal by the branch rule holds too.
			cfg.Rules.Refs = []string{"main"}
			got = RejudgeRefusal(rec, []TrustConfig{cfg}, now)
			want := RejudgeRefused
			if got.State != want || got.Reasons[0] != RefuseRef {
				t.Fatalf("unchanged rules: %+v, want %s", got, want)
			}

			// The branch rule fixed, but events now limit to push: still
			// refused, for the new cause.
			cfg.Rules = Rules{Refs: []string{"feature/*"}, Events: []string{"push"}}
			got = RejudgeRefusal(rec, []TrustConfig{cfg}, now)
			if got.State != want || len(got.Reasons) != 1 || got.Reasons[0] != RefuseEvent {
				t.Fatalf("another cause now: %+v", got)
			}

			// A disabled, deleted or other-issuer configuration judges nothing.
			cfg.Rules = Rules{Refs: []string{"feature/*"}}
			for _, other := range []func(*TrustConfig){
				func(c *TrustConfig) { c.Enabled = false },
				func(c *TrustConfig) { c.Issuer = "https://other.example.test" },
				func(c *TrustConfig) { c.Provider = ProviderGitHub },
			} {
				c := cfg
				other(&c)
				if got := RejudgeRefusal(rec, []TrustConfig{c}, now); got.State != RejudgeUnknown {
					t.Fatalf("configuration out of reach: %+v", got)
				}
			}
			if got := RejudgeRefusal(rec, nil, now); got.State != RejudgeUnknown {
				t.Fatalf("no configuration: %+v", got)
			}
		})
	}
}

// What the old record does not keep is taken at the value that admits less:
// GitLab's ref_protected is unknown, so a protected-branch rule never reads
// as admitted.
func TestRejudgeRefusal_OldRecordNeverOverAdmits(t *testing.T) {
	now := time.Now()
	mr := rjGitLabMR()
	mr.RefProtected = true
	cfg := rjConfig(Rules{Refs: []string{"main"}})
	old := rjRefusal(mr, cfg, RefuseRef, true)
	cfg.Rules = Rules{Refs: []string{"feature/*"}, RequireProtectedRef: true}
	if got := RejudgeRefusal(old, []TrustConfig{cfg}, now); got.State != RejudgeUnknown {
		t.Fatalf("old record under a protected-branch rule: %+v", got)
	}
	// The kept claims say it is protected: admitted.
	kept := rjRefusal(mr, cfg, RefuseRef, false)
	if got := RejudgeRefusal(kept, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted {
		t.Fatalf("kept claims under a protected-branch rule: %+v", got)
	}

	// An old record is judged only by configurations that judged it (the
	// audience was not kept) while one of them is left; once none is, by
	// the others of its provider and issuer.
	fresh := rjConfig(Rules{Refs: []string{"feature/*"}})
	if got := RejudgeRefusal(old, []TrustConfig{cfg, fresh}, now); got.State != RejudgeUnknown {
		t.Fatalf("old record, the configuration that judged it is left: %+v", got)
	}
	if got := RejudgeRefusal(old, []TrustConfig{fresh}, now); got.State != RejudgeAdmitted {
		t.Fatalf("old record, the configuration that judged it is gone: %+v", got)
	}
	// Kept claims reach any configuration of the token's audience, not another audience.
	if got := RejudgeRefusal(kept, []TrustConfig{fresh}, now); got.State != RejudgeAdmitted {
		t.Fatalf("kept claims, same audience: %+v", got)
	}
	fresh.Audience = "aud-2"
	if got := RejudgeRefusal(kept, []TrustConfig{fresh}, now); got.State != RejudgeUnknown {
		t.Fatalf("kept claims, other audience: %+v", got)
	}
}

func TestRejudgeRefusal_NotARuleNeverJudged(t *testing.T) {
	cfg := rjConfig(Rules{})
	for _, code := range []string{"replay", RefuseMissingClaims, RefuseSSHRerun, RefuseRepositoryBlocked, "no_matching_configuration", "pipeline_cap"} {
		rec := rjRefusal(rjGitLabMR(), cfg, code, false)
		if got := RejudgeRefusal(rec, []TrustConfig{cfg}, time.Now()); got.State != RejudgeUnknown {
			t.Fatalf("%s: %+v", code, got)
		}
	}
	// No reason at all.
	rec := rjRefusal(rjGitLabMR(), cfg, RefuseRef, false)
	rec.Reasons = nil
	if got := RejudgeRefusal(rec, []TrustConfig{cfg}, time.Now()); got.State != RejudgeUnknown {
		t.Fatalf("no reasons: %+v", got)
	}
}

// Old GitHub records: the pull request ref gives the pull/N branch the
// exchange matched; providers whose old records lack claims are unknown.
func TestLegacyRefusalClaims(t *testing.T) {
	gh := TokenRefusal{Provider: string(ProviderGitHub), Issuer: GitHubIssuer, Repository: "acme/api",
		Ref: "refs/pull/7/merge", Event: "pull_request"}
	c, ok := LegacyRefusalClaims(gh)
	if !ok || c.RefName() != "pull/7" || c.PullRequest != "7" || c.IsForkEvent() {
		t.Fatalf("github pull request: %+v %v", c, ok)
	}
	if r := (Rules{Refs: []string{"pull/*"}}).Admit(c); r != nil {
		t.Fatalf("pull/* must admit the rebuilt claims: %v", r)
	}
	for _, p := range []Provider{ProviderAzureDevOps, ProviderBitbucket, ProviderCircleCI, ProviderJenkins} {
		if _, ok := LegacyRefusalClaims(TokenRefusal{Provider: string(p), Repository: "a/b", Ref: "refs/heads/x"}); ok {
			t.Fatalf("%s old record rebuilt", p)
		}
	}
	if _, ok := LegacyRefusalClaims(TokenRefusal{Provider: string(ProviderGitHub), Ref: "refs/heads/x"}); ok {
		t.Fatal("record without repository rebuilt")
	}
}

// The kept claims survive the audit metadata's JSON round trip.
func TestRefusedClaimsRoundTrip(t *testing.T) {
	c := rjGitLabMR()
	c.RefProtected, c.OrgID, c.PullRequest = true, "org-1", "12"
	want := NewRefusedClaims(c)
	raw, err := json.Marshal(want.Map())
	if err != nil {
		t.Fatal(err)
	}
	var got RefusedClaims
	if err := json.Unmarshal(raw, &got); err != nil || got != want {
		t.Fatalf("round trip: %+v != %+v (%v)", got, want, err)
	}
	rebuilt := got.claims()
	if rebuilt.RefName() != c.RefName() || rebuilt.WorkflowDefinition() != c.WorkflowDefinition() ||
		rebuilt.IsForkEvent() != c.IsForkEvent() || rebuilt.RefProtected != c.RefProtected {
		t.Fatalf("rebuilt claims differ: %+v", rebuilt)
	}
}

func TestAdmittingRule(t *testing.T) {
	c := rjGitLabMR()
	cases := []struct {
		rules       Rules
		code        string
		rule, value string
	}{
		{Rules{Refs: []string{"main", "feature/*"}}, RefuseRef, "refs", "feature/*"},
		{Rules{Refs: []string{"refs/heads/feature/PROJ-7-template-mr"}}, RefuseRef, "refs", "refs/heads/feature/PROJ-7-template-mr"},
		{Rules{}, RefuseRef, "refs", ""},
		{Rules{Repositories: []string{"example/*"}}, RefuseRepository, "repositories", "example/*"},
		{Rules{Owners: []string{"example"}}, RefuseOwner, "owners", "example"},
		{Rules{AllRepositories: true}, RefuseRepository, "all_repositories", ""},
		{Rules{Events: []string{"merge_request_event"}}, RefuseEvent, "events", "merge_request_event"},
		{Rules{}, RefuseForkPullRequest, "allow_fork_pull_requests", ""},
	}
	for _, tc := range cases {
		if rule, value := tc.rules.AdmittingRule(tc.code, c); rule != tc.rule || value != tc.value {
			t.Errorf("%s %+v: %s %q, want %s %q", tc.code, tc.rules, rule, value, tc.rule, tc.value)
		}
	}
}

// Records written before the exchange kept the issuer and the configurations
// that refused (before the issuer and configs metadata existed) name neither:
// they must still be judged by the provider's configurations, or a refusal
// whose cause a rule change removed stays "still refused" with a fix that is
// already applied.
func TestRejudgeRefusal_OldRecordWithoutIssuerOrConfigs(t *testing.T) {
	now := time.Now()
	c := ParseGitLabClaims(map[string]any{
		"iss": rjIssuer, "jti": "j1", "project_path": "group-a/app", "ref": "feature/T-1-x", "ref_type": "branch",
		"sha": "abc", "pipeline_source": "merge_request_event",
	})
	cfg := rjConfig(Rules{Owners: []string{"group-a", "group-b"}, Repositories: []string{"group-a/*", "group-b/**"},
		Refs: []string{"feature/*", "feature/**", "develop"}})
	old := rjRefusal(c, cfg, RefuseRef, true)
	old.Issuer, old.Configs = "", nil
	if got := RejudgeRefusal(old, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted || got.Value != "feature/*" {
		t.Fatalf("old record without issuer or configs, rules now admit it: %+v", got)
	}

	// The issuer is kept but the configuration that refused was deleted and
	// created again (a new id).
	gone := rjRefusal(c, rjConfig(Rules{Refs: []string{"main"}}), RefuseRef, true)
	if got := RejudgeRefusal(gone, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted {
		t.Fatalf("old record whose configuration is gone: %+v", got)
	}
	// Recorded without configurations but with the issuer, with a trailing slash.
	slash := old
	slash.Issuer = rjIssuer + "/"
	if got := RejudgeRefusal(slash, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted {
		t.Fatalf("issuer with a trailing slash: %+v", got)
	}

	// Without the issuer, two issuers of the provider make it ambiguous:
	// unknown, never a guess.
	other := rjConfig(Rules{Refs: []string{"feature/*"}})
	other.Issuer = "https://gitlab.other.example.test"
	if got := RejudgeRefusal(old, []TrustConfig{cfg, other}, now); got.State != RejudgeUnknown {
		t.Fatalf("old record without issuer, two issuers: %+v", got)
	}
	// A disabled configuration of the other issuer does not count.
	other.Enabled = false
	if got := RejudgeRefusal(old, []TrustConfig{cfg, other}, now); got.State != RejudgeAdmitted {
		t.Fatalf("old record without issuer, other issuer disabled: %+v", got)
	}
	// The rules still refuse its branch: the ref was kept, so still refused.
	cfg.Rules.Refs = []string{"develop"}
	if got := RejudgeRefusal(old, []TrustConfig{cfg}, now); got.State != RejudgeRefused || got.Reasons[0] != RefuseRef {
		t.Fatalf("old record still refused by the branch rule: %+v", got)
	}
	// A rule on a value the record never kept (whether the ref is
	// protected), or kept only since the issuer was (the environment):
	// unknown, never a guess.
	cfg.Rules = Rules{Refs: []string{"feature/*"}, RequireProtectedRef: true}
	if got := RejudgeRefusal(old, []TrustConfig{cfg}, now); got.State != RejudgeUnknown {
		t.Fatalf("old record under a protected-branch rule: %+v", got)
	}
	cfg.Rules = Rules{Refs: []string{"feature/*"}, Environments: []string{"prod"}}
	if got := RejudgeRefusal(old, []TrustConfig{cfg}, now); got.State != RejudgeUnknown {
		t.Fatalf("old record without the environment kept: %+v", got)
	}
	if got := RejudgeRefusal(slash, []TrustConfig{cfg}, now); got.State != RejudgeRefused || got.Reasons[0] != RefuseEnvironment {
		t.Fatalf("record with the environment kept: %+v", got)
	}
	// A configuration that judged it and still exists keeps deciding alone:
	// another configuration that admits it is not used (the audience was not
	// kept, and the one that judged it saw the token).
	judged := rjConfig(Rules{Refs: []string{"main"}})
	rec := rjRefusal(c, judged, RefuseRef, true)
	if got := RejudgeRefusal(rec, []TrustConfig{judged, rjConfig(Rules{Refs: []string{"feature/*"}})}, now); got.State != RejudgeRefused {
		t.Fatalf("judged configuration still there: %+v", got)
	}
}

// A project that waited for approval is judged again: still waiting while
// the configuration holds new projects and has not approved it; allowed once
// its group or the project is listed, or once the configuration accepts new
// projects; and a hold configuration's other rules still refuse first.
func TestRejudgeRefusal_PendingProject(t *testing.T) {
	now := time.Now()
	job := rjGitLabMR()
	for _, legacy := range []bool{false, true} {
		cfg := rjConfig(Rules{AllRepositories: true, NewRepositories: NewRepositoriesHold})
		rec := rjRefusal(job, cfg, RefuseRepositoryPending, legacy)
		got := RejudgeRefusal(rec, []TrustConfig{cfg}, now)
		if got.State != RejudgeRefused || len(got.Reasons) != 1 || got.Reasons[0] != RefuseRepositoryPending {
			t.Fatalf("legacy=%v still held: %+v", legacy, got)
		}
		cfg.Rules.Owners = []string{"example"}
		if got := RejudgeRefusal(rec, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted || got.Rule != "owners" || got.Value != "example" {
			t.Fatalf("legacy=%v group approved: %+v", legacy, got)
		}
		cfg.Rules.Owners, cfg.Rules.Repositories = nil, []string{"example/ci-lab"}
		if got := RejudgeRefusal(rec, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted || got.Value != "example/ci-lab" {
			t.Fatalf("legacy=%v project approved: %+v", legacy, got)
		}
		cfg.Rules.Repositories, cfg.Rules.NewRepositories = nil, NewRepositoriesAccept
		if got := RejudgeRefusal(rec, []TrustConfig{cfg}, now); got.State != RejudgeAdmitted || got.Rule != "new_repositories" {
			t.Fatalf("legacy=%v accepts new projects: %+v", legacy, got)
		}
		cfg.Rules.NewRepositories, cfg.Rules.Refs = NewRepositoriesHold, []string{"main"}
		if got := RejudgeRefusal(rec, []TrustConfig{cfg}, now); got.State != RejudgeRefused || got.Reasons[0] != RefuseRef {
			t.Fatalf("legacy=%v branch rule first: %+v", legacy, got)
		}
	}
}
