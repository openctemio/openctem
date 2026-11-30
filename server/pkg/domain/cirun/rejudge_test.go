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
		"iss": rjIssuer, "jti": "j1", "project_path": "cybersec/cicd-lab", "project_id": "7",
		"ref": "feature/SDLCLAB-7-template-mr", "ref_type": "branch", "sha": "abc123",
		"pipeline_source": "merge_request_event", "ci_config_ref_uri": "gitlab.example.test/cybersec/cicd-lab//.gitlab-ci.yml@refs/heads/feature/SDLCLAB-7-template-mr",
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

			// Unchanged rules: still refused with kept claims; an old record
			// proves nothing by a refusal (unknown).
			cfg.Rules.Refs = []string{"main"}
			got = RejudgeRefusal(rec, []TrustConfig{cfg}, now)
			want := RejudgeRefused
			if legacy {
				want = RejudgeUnknown
			}
			if got.State != want {
				t.Fatalf("unchanged rules: %+v, want %s", got, want)
			}

			// The branch rule fixed, but events now limit to push: still
			// refused, for the new cause.
			cfg.Rules = Rules{Refs: []string{"feature/*"}, Events: []string{"push"}}
			got = RejudgeRefusal(rec, []TrustConfig{cfg}, now)
			if got.State != want || (!legacy && (len(got.Reasons) != 1 || got.Reasons[0] != RefuseEvent)) {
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
	// audience was not kept).
	fresh := rjConfig(Rules{Refs: []string{"feature/*"}})
	if got := RejudgeRefusal(old, []TrustConfig{fresh}, now); got.State != RejudgeUnknown {
		t.Fatalf("old record and a configuration that never judged it: %+v", got)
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
	for _, code := range []string{"replay", RefuseMissingClaims, RefuseSSHRerun, RefuseRepositoryPending, "no_matching_configuration", "pipeline_cap"} {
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
		{Rules{Refs: []string{"refs/heads/feature/SDLCLAB-7-template-mr"}}, RefuseRef, "refs", "refs/heads/feature/SDLCLAB-7-template-mr"},
		{Rules{}, RefuseRef, "refs", ""},
		{Rules{Repositories: []string{"cybersec/*"}}, RefuseRepository, "repositories", "cybersec/*"},
		{Rules{Owners: []string{"cybersec"}}, RefuseOwner, "owners", "cybersec"},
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
