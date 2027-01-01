package findingdetails

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/confirmedrepo"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func confirmed(t *testing.T, name string, p integration.Provider) Source {
	t.Helper()
	a, ok := confirmedrepo.ParseName(name)
	if !ok {
		t.Fatal(name)
	}
	return Source{Repository: true, Name: name, Confirmed: &confirmedrepo.Repository{Address: a, Provider: p}}
}

func placed(t *testing.T, source vulnerability.FindingSource, path string, line int) *vulnerability.Finding {
	t.Helper()
	f := finding(t, source)
	f.SetLocation(path, line, line, 0, 0)
	f.SetBranchInfo("main", commit)
	return f
}

func TestCodeAccess_ConfirmedRepository(t *testing.T) {
	src := confirmed(t, "git.example.com/team/shop", integration.ProviderGitLab)
	a := readFrom(t, placed(t, vulnerability.FindingSourceSAST, "app/db.py", 14), src).CodeAccess()
	if a.Fetch == nil || *a.Fetch != (CodeFetch{URL: "https://git.example.com/team/shop.git", Commit: commit}) {
		t.Errorf("fetch: %+v", a.Fetch)
	}
	if a.Source == nil || *a.Source != (CodeSource{Provider: "gitlab", Host: "git.example.com", Project: "team/shop",
		WebURL: "https://git.example.com/team/shop/-/blob/" + commit + "/app/db.py#L14"}) {
		t.Errorf("source: %+v", a.Source)
	}
	if !strings.Contains(a.Say, sayReadAt) || !strings.Contains(a.Say, saySteps) || strings.Contains(a.Say, sayClaim) {
		t.Errorf("say: %s", a.Say)
	}

	// Without a commit there is a place to look, and nothing to fetch or open.
	f := placed(t, vulnerability.FindingSourceSAST, "app/db.py", 14)
	f.SetBranchInfo("main", "")
	a = readFrom(t, f, src).CodeAccess()
	if a.Source == nil || a.Source.WebURL != "" || a.Fetch != nil || !strings.Contains(a.Say, sayRead) || strings.Contains(a.Say, "at this commit") {
		t.Errorf("no commit: %+v, %+v", a, a.Source)
	}

	// A dependency is fixed in the same repository.
	a = readFrom(t, placed(t, vulnerability.FindingSourceSCA, "go.mod", 0), src).CodeAccess()
	if a.Fetch == nil || a.Source == nil || strings.Contains(a.Source.WebURL, "#") {
		t.Errorf("package: %+v, %+v", a, a.Source)
	}
}

func TestCodeAccess_NoSourceForSecrets(t *testing.T) {
	src := confirmed(t, "git.example.com/team/shop", integration.ProviderGitLab)
	f := placed(t, vulnerability.FindingSourceSecret, "app/db.py", 14)
	f.SetSecretType("password")
	if a := readFrom(t, f, src).CodeAccess(); a != nil {
		t.Errorf("a leaked secret: %+v", a)
	}
	for _, path := range []string{".env", "deploy/.env.production", "prod.env", "keys/server.pem", "tls/server.key", "home/id_rsa", "id_ed25519.pub",
		".ssh/config", ".aws/credentials", "config/secrets.yml", "credentials.json", ".npmrc", "infra/prod.tfvars", "terraform.tfstate.backup", ".git-credentials", `deploy\.env`} {
		a := readFrom(t, placed(t, vulnerability.FindingSourceIaC, path, 3), src).CodeAccess()
		if a == nil || a.Source != nil || a.Fetch != nil || a.Also != nil || strings.Contains(a.Say, "Read it") {
			t.Errorf("%s: %+v", path, a)
		}
	}
	for _, path := range []string{"app/secrets.py", "internal/password.go", "environment.ts", "app/keyboard.js", "src/credentials_test.go"} {
		if a := readFrom(t, placed(t, vulnerability.FindingSourceSAST, path, 3), src).CodeAccess(); a.Source == nil || a.Fetch == nil {
			t.Errorf("%s is code: %+v", path, a)
		}
	}
}

func TestCodeAccess_WebURLIsEscaped(t *testing.T) {
	src := confirmed(t, "github.com/acme/shop", integration.ProviderGitHub)
	for path, want := range map[string]string{
		"app/a b.py":        "/app/a%20b.py#L3",
		"app/[id]/page.tsx": "/app/%5Bid%5D/page.tsx#L3",
		"app/đơn.py":        "/app/%C4%91%C6%A1n.py#L3",
	} {
		a := readFrom(t, placed(t, vulnerability.FindingSourceSAST, path, 3), src).CodeAccess()
		if a.Source == nil || a.Source.WebURL != "https://github.com/acme/shop/blob/"+commit+want {
			t.Errorf("%q: %+v", path, a.Source)
		}
	}
	for _, path := range []string{"../x", "a/../../x", "a?b", "a#b", "a%2fb", "a\nb", "a;b", "$(x)", "/etc/passwd"} {
		a := readFrom(t, placed(t, vulnerability.FindingSourceSAST, path, 3), src).CodeAccess()
		if a.Source == nil || a.Source.WebURL != "" || a.Fetch != nil {
			t.Errorf("%q: %+v, %+v", path, a.Source, a.Fetch)
		}
	}
	if a := readFrom(t, placed(t, vulnerability.FindingSourceSAST, "a.py", -3), src).CodeAccess(); a.Source == nil || a.Source.WebURL != "" {
		t.Errorf("a line below zero: %+v", a.Source)
	}
}

func TestCodeAccess_ProviderIsNeverGuessed(t *testing.T) {
	for _, name := range []string{"gitlab.evil.example/team/shop", "github.com/acme/shop"} {
		a := readFrom(t, placed(t, vulnerability.FindingSourceSAST, "app/db.py", 14), confirmed(t, name, "")).CodeAccess()
		if a.Source == nil || a.Source.Provider != "" || a.Source.WebURL != "" || a.Fetch == nil {
			t.Errorf("%s: %+v, %+v", name, a.Source, a.Fetch)
		}
	}
}
