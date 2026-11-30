package cirun

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// testdata/ref-rules.json is read by this test and by the console's
// ref-rules.test.ts, so the matcher the console previews with cannot drift
// from the one the server applies.
type refFixture struct {
	Admit []struct {
		Case     string   `json:"case"`
		Refs     []string `json:"refs"`
		Ref      string   `json:"ref"`
		Branch   string   `json:"branch"`
		Admitted bool     `json:"admitted"`
		Entry    string   `json:"entry"`
	} `json:"admit"`
}

func TestRefRulesFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/ref-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var f refFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Admit) < 20 {
		t.Fatalf("fixture too small: %d cases", len(f.Admit))
	}
	for _, tc := range f.Admit {
		t.Run(tc.Case, func(t *testing.T) {
			c := Claims{Provider: ProviderGitHub, Repository: "acme/api", SHA: "s", JTI: "j", Ref: tc.Ref, Branch: tc.Branch}
			r := Rules{Owners: []string{"acme"}, Refs: tc.Refs}
			if got := r.Admit(c) == nil; got != tc.Admitted {
				t.Fatalf("Admit(%q, branch %q) with %q = %v, want %v", tc.Ref, tc.Branch, tc.Refs, got, tc.Admitted)
			}
			// The entry the console names ("Allowed by ...") is the first that matches.
			if tc.Admitted && len(tc.Refs) > 0 {
				name := c.RefName()
				i := slices.IndexFunc(tc.Refs, func(p string) bool { return refMatch(p, c.Ref) || refMatch(p, name) })
				if i < 0 || tc.Refs[i] != tc.Entry {
					t.Fatalf("first matching entry = %d, want %q", i, tc.Entry)
				}
			}
		})
	}
}

// Validation stays strict: a malformed glob is refused when saved.
func TestRefRulesValidationRefusesBadGlob(t *testing.T) {
	c := &TrustConfig{Name: "x", Provider: ProviderGitHub, Rules: Rules{Owners: []string{"acme"}, Refs: []string{"feat[ure"}}}
	c.Normalize()
	if err := c.Validate(); err == nil {
		t.Fatal("an unterminated class was accepted")
	}
}

func TestRefPatternValidation(t *testing.T) {
	long := strings.Repeat("a", maxRefPatternLen+1)
	manyParts := strings.TrimSuffix(strings.Repeat("a/", maxRefPatternSeg+1), "/")
	for pat, bad := range map[string]bool{
		"main": false, "feature/**": false, "**/hotfix-*": false, "team/*/feature/**": false, "refs/tags/v*": false,
		"a**b": true, "feature/a**": true, "feat[ure": true, long: true, manyParts: true, "a//b": true,
	} {
		if err := validateGlob(pat); (err != nil) != bad {
			t.Errorf("validateGlob(%q) = %v, refused want %v", pat, err, bad)
		}
	}
	c := &TrustConfig{TenantID: shared.NewID(), Name: "x", Provider: ProviderGitHub, Rules: Rules{Owners: []string{"acme"}, Refs: []string{"a**b"}}}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `"a**b"`) {
		t.Fatalf("Validate = %v, want a refs error naming the entry", err)
	}
	// Many ** parts do not blow up.
	if globMatch(strings.Repeat("**/", 30)+"x", strings.Repeat("a/", 100)+"y") {
		t.Error("matched")
	}
}

// "All" in the ways a user writes it, for GitHub and GitLab tokens: a push to
// a branch, a nested branch and a tag.
func TestRefsAllCases(t *testing.T) {
	gh := func(ref string) Claims {
		return githubClaims(map[string]any{"ref": ref, "event_name": "push"})
	}
	gl := func(ref, typ string) Claims {
		return ParseGitLabClaims(map[string]any{"project_path": "acme/api", "ref": ref, "ref_type": typ, "sha": "s", "jti": "j", "pipeline_source": "push"})
	}
	type job struct {
		name string
		c    Claims
		tag  bool
	}
	jobs := []job{
		{"github branch", gh("refs/heads/main"), false},
		{"github nested branch", gh("refs/heads/feature/team/x"), false},
		{"github tag", gh("refs/tags/v1.0.0"), true},
		{"gitlab branch", gl("main", "branch"), false},
		{"gitlab nested branch", gl("feature/team/x", "branch"), false},
		{"gitlab tag", gl("v1.0.0", "tag"), true},
	}
	for _, rules := range []struct {
		refs           []string
		branches, tags bool
	}{
		{nil, true, true},
		{[]string{"**"}, true, true},
		{[]string{"refs/heads/**"}, true, false},
		{[]string{"refs/tags/**"}, false, true},
	} {
		for _, j := range jobs {
			want := rules.branches
			if j.tag {
				want = rules.tags
			}
			r := Rules{Owners: []string{"acme"}, Refs: rules.refs}
			if got := r.Admit(j.c) == nil; got != want {
				t.Errorf("%s with refs %q: admitted %v, want %v (ref %q)", j.name, rules.refs, got, want, j.c.Ref)
			}
		}
	}
}

// A pull request is matched as pull/<number> (the token names the pull
// request, not its head branch: head_ref is a name the author picks); a
// detached GitLab merge request pipeline as merge-requests/<number>; a
// GitLab merge request token whose ref is the source branch (as GitLab's
// ID token documentation describes) is matched on that branch.
func TestRefsPullAndMergeRequests(t *testing.T) {
	pr := githubClaims(map[string]any{"ref": "refs/pull/17/merge", "head_ref": "feature/x", "base_ref": "main", "event_name": "pull_request"})
	mr := ParseGitLabClaims(map[string]any{"project_path": "acme/api", "ref": "refs/merge-requests/5/head", "sha": "s", "jti": "j", "pipeline_source": "merge_request_event"})
	src := ParseGitLabClaims(map[string]any{"project_path": "acme/api", "ref": "feature/SDLCLAB-7-template-mr", "ref_type": "branch", "sha": "s", "jti": "j", "pipeline_source": "merge_request_event"})
	for _, tc := range []struct {
		name string
		c    Claims
		refs []string
		want bool
	}{
		{"github pr by number", pr, []string{"pull/*"}, true},
		{"github pr is not matched on head_ref", pr, []string{"feature/*"}, false},
		{"github pr is not matched on base_ref", pr, []string{"main"}, false},
		{"gitlab detached mr by number", mr, []string{"merge-requests/*"}, true},
		{"gitlab detached mr is not a feature branch", mr, []string{"feature/**"}, false},
		{"gitlab mr whose ref is the source branch", src, []string{"feature/SDLCLAB-*"}, true},
		{"gitlab mr source branch not listed", src, []string{"main"}, false},
	} {
		r := Rules{Owners: []string{"acme"}, Refs: tc.refs, AllowForkPullRequests: true}
		if got := r.Admit(tc.c) == nil; got != tc.want {
			t.Errorf("%s: admitted %v, want %v", tc.name, got, tc.want)
		}
	}
}
