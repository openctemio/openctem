package confirmedrepo

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

// world is what two organizations have stored; every answer is for the
// organization that is asked about.
type world struct {
	connections map[shared.ID][]*integration.IntegrationWithSCM
	apps        map[shared.ID][]scmapp.Installation
	groups      map[shared.ID][]scmapp.GitLabConnection
	ran         map[shared.ID]map[shared.ID][]string
	scope       map[shared.ID][]*scopedom.Target
	hidden      map[shared.ID]bool
	err         error
	reads       int
}

func (w *world) ListIntegrationsWithSCM(_ context.Context, t shared.ID) ([]*integration.IntegrationWithSCM, error) {
	w.reads++
	return w.connections[t], w.err
}

func (w *world) List(_ context.Context, t shared.ID) ([]scmapp.Installation, error) {
	w.reads++
	return w.apps[t], nil
}

func (w *world) ListGitLab(_ context.Context, t shared.ID) ([]scmapp.GitLabConnection, error) {
	w.reads++
	return w.groups[t], nil
}

func (w *world) VerifiedRepositories(_ context.Context, t shared.ID, _ []shared.ID) (map[shared.ID][]string, error) {
	w.reads++
	return w.ran[t], nil
}

func (w *world) ListActiveTargets(_ context.Context, t string) ([]*scopedom.Target, error) {
	w.reads++
	return w.scope[shared.MustIDFromString(t)], nil
}

func (w *world) VerifiedDomainNames(context.Context, shared.ID) ([]string, error) {
	return []string{"example.com"}, nil
}

func (w *world) FilterForCaller(context.Context, shared.ID, []shared.ID) (func(shared.ID) bool, error) {
	w.reads++
	return func(id shared.ID) bool { return !w.hidden[id] }, nil
}

func (w *world) service() *Service {
	return New(Sources{Connections: w, Apps: w, Pipelines: w, Scope: w, Roots: w, Visible: w, AppHost: "github.com"})
}

func connection(tenant shared.ID, p integration.Provider, address, owner string, status integration.Status) *integration.IntegrationWithSCM {
	i := integration.NewIntegration(shared.NewID(), tenant, "git", integration.CategorySCM, p, integration.AuthTypeToken)
	i.SetBaseURL(address)
	i.SetStatus(status)
	ext := integration.NewSCMExtension(i.ID())
	ext.SetSCMOrganization(owner)
	return integration.NewIntegrationWithSCM(i, ext)
}

func entry(t *testing.T, tenant shared.ID, kind scopedom.TargetType, pattern string, program bool) *scopedom.Target {
	t.Helper()
	e, err := scopedom.NewTarget(tenant, kind, pattern, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if program {
		id := shared.NewID()
		if err := e.SetAuthorization(scopedom.AuthProgram, &id); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestConfirmed(t *testing.T) {
	const gitlab, github = integration.ProviderGitLab, integration.ProviderGitHub
	up := integration.StatusConnected
	tenant, asset := shared.NewID(), shared.NewID()
	one := func(c *integration.IntegrationWithSCM) func(*world) {
		return func(w *world) { w.connections[tenant] = []*integration.IntegrationWithSCM{c} }
	}
	app := func(i scmapp.Installation) func(*world) {
		return func(w *world) { w.apps[tenant] = []scmapp.Installation{i} }
	}
	in := func(kind scopedom.TargetType, pattern string, program bool) func(*world) {
		return func(w *world) { w.scope[tenant] = []*scopedom.Target{entry(t, tenant, kind, pattern, program)} }
	}
	for _, c := range []struct {
		what, name string
		has        func(*world)
		clone      string // "": not confirmed
		provider   integration.Provider
	}{
		{"nothing stored", "git.example.com/team/shop", func(*world) {}, "", ""},
		{"a connection to the group", "git.example.com/team/shop", one(connection(tenant, gitlab, "https://git.example.com", "team", up)), "https://git.example.com/team/shop.git", gitlab},
		{"another group of the server", "git.example.com/team/shop", one(connection(tenant, gitlab, "https://git.example.com", "tea", up)), "", ""},
		{"a connection that names no group", "git.example.com/team/shop", one(connection(tenant, gitlab, "https://git.example.com", "", up)), "", ""},
		{"a connection that is not connected", "git.example.com/team/shop", one(connection(tenant, gitlab, "https://git.example.com", "team", integration.StatusDisabled)), "", ""},
		{"a server with its own port", "git.example.com:8443/team/shop", one(connection(tenant, gitlab, "https://git.example.com:8443", "team", up)), "https://git.example.com:8443/team/shop.git", gitlab},
		{"another server on the host", "git.example.com:8443/team/shop", one(connection(tenant, gitlab, "https://git.example.com", "team", up)), "", ""},
		{"the public host by its API address", "github.com/acme/shop", one(connection(tenant, github, "https://api.github.com", "Acme", up)), "https://github.com/acme/shop.git", github},
		{"a server of Bitbucket", "git.example.com/team/shop", one(connection(tenant, integration.ProviderBitbucket, "https://git.example.com", "team", up)), "https://git.example.com/scm/team/shop.git", integration.ProviderBitbucket},
		{"Azure DevOps", "dev.azure.com/acme/web/shop", one(connection(tenant, integration.ProviderAzureDevOps, "", "acme", up)), "https://dev.azure.com/acme/web/_git/shop", integration.ProviderAzureDevOps},
		{"the app on all repositories", "github.com/acme/shop", app(scmapp.Installation{AccountLogin: "Acme", RepositorySelection: "all", Status: scmapp.StatusActive}), "https://github.com/acme/shop.git", github},
		{"the app on some repositories", "github.com/acme/shop", app(scmapp.Installation{AccountLogin: "Acme", RepositorySelection: "selected", Status: scmapp.StatusActive}), "", ""},
		{"the app suspended", "github.com/acme/shop", app(scmapp.Installation{AccountLogin: "Acme", RepositorySelection: "all", Status: scmapp.StatusSuspended}), "", ""},
		{"a GitLab group below a path", "git.example.com/gitlab/team/shop", func(w *world) {
			w.groups[tenant] = []scmapp.GitLabConnection{{Host: "git.example.com/gitlab", GroupPath: "team", Status: scmapp.StatusActive}}
		}, "https://git.example.com/gitlab/team/shop.git", gitlab},
		{"a repository entry", "git.example.com/team/shop", in(scopedom.TargetTypeRepository, "git.example.com/team/*", false), "https://git.example.com/team/shop.git", ""},
		{"a host that only sounds like GitLab", "gitlab.evil.example/team/shop", in(scopedom.TargetTypeRepository, "gitlab.evil.example/team/*", false), "https://gitlab.evil.example/team/shop.git", ""},
		{"the public host without a connection", "github.com/acme/shop", in(scopedom.TargetTypeRepository, "github.com/acme/*", false), "https://github.com/acme/shop.git", ""},
		{"an entry for the host only", "git.example.com/team/shop", in(scopedom.TargetTypeDomain, "git.example.com", false), "", ""},
		{"an entry of a program", "git.example.com/team/shop", in(scopedom.TargetTypeRepository, "git.example.com/team/*", true), "", ""},
		{"a checked run", "git.example.com/team/shop", func(w *world) {
			w.ran[tenant] = map[shared.ID][]string{asset: {"git.example.com/team/shop"}}
		}, "https://git.example.com/team/shop.git", ""},
		{"a checked run of another name", "git.example.com/team/shop", func(w *world) {
			w.ran[tenant] = map[shared.ID][]string{asset: {"git.example.com/team/other"}}
		}, "", ""},
		{"no repository name", "shop", in(scopedom.TargetTypeRepository, "git.example.com/team/*", false), "", ""},
	} {
		w := &world{connections: map[shared.ID][]*integration.IntegrationWithSCM{}, apps: map[shared.ID][]scmapp.Installation{},
			groups: map[shared.ID][]scmapp.GitLabConnection{}, ran: map[shared.ID]map[shared.ID][]string{},
			scope: map[shared.ID][]*scopedom.Target{}, hidden: map[shared.ID]bool{}}
		c.has(w)
		ask := func(tenant shared.ID) map[shared.ID]Repository {
			got, err := w.service().Confirmed(context.Background(), tenant, map[shared.ID]string{asset: c.name})
			if err != nil {
				t.Fatalf("%s: %v", c.what, err)
			}
			return got
		}
		r, ok := ask(tenant)[asset]
		if ok != (c.clone != "") || (ok && (r.CloneURL() != c.clone || r.Provider != c.provider)) {
			t.Errorf("%s: %v, %q of %q, want %q of %q", c.what, ok, r.CloneURL(), r.Provider, c.clone, c.provider)
		}
		if got := ask(shared.NewID()); len(got) != 0 {
			t.Errorf("%s: another organization gets %v", c.what, got)
		}
		w.hidden[asset] = true
		if got := ask(tenant); len(got) != 0 {
			t.Errorf("%s: one who may not see the asset gets %v", c.what, got)
		}
	}
}

// A connection that does not cover the repository still tells what its server is.
func TestConfirmed_ProviderOfTheServer(t *testing.T) {
	tenant, asset := shared.NewID(), shared.NewID()
	w := &world{
		connections: map[shared.ID][]*integration.IntegrationWithSCM{tenant: {connection(tenant, integration.ProviderGitLab, "https://git.example.com", "other", integration.StatusConnected)}},
		scope:       map[shared.ID][]*scopedom.Target{tenant: {entry(t, tenant, scopedom.TargetTypeRepository, "git.example.com/team/*", false)}},
	}
	got, err := w.service().Confirmed(context.Background(), tenant, map[shared.ID]string{asset: "git.example.com/team/shop"})
	if err != nil || got[asset].Provider != integration.ProviderGitLab {
		t.Errorf("%v %+v", err, got)
	}
}

func TestConfirmed_QueriesDoNotGrow(t *testing.T) {
	tenant := shared.NewID()
	reads := func(n int) int {
		w, names := &world{}, map[shared.ID]string{}
		for range n {
			names[shared.NewID()] = "git.example.com/team/shop"
		}
		if _, err := w.service().Confirmed(context.Background(), tenant, names); err != nil {
			t.Fatal(err)
		}
		return w.reads
	}
	if a, b := reads(1), reads(50); a != b || a == 0 {
		t.Errorf("%d reads for one, %d for fifty", a, b)
	}
}

// What cannot be read confirms nothing.
func TestConfirmed_FailsClosed(t *testing.T) {
	names := map[shared.ID]string{shared.NewID(): "git.example.com/team/shop"}
	if got, err := (&world{err: errors.New("down")}).service().Confirmed(context.Background(), shared.NewID(), names); err == nil || len(got) != 0 {
		t.Errorf("%v, %v", got, err)
	}
	if got, err := New(Sources{}).Confirmed(context.Background(), shared.NewID(), names); err == nil || len(got) != 0 {
		t.Errorf("%v, %v", got, err)
	}
}

func TestWebURL(t *testing.T) {
	at := func(name string, p integration.Provider) Repository {
		a, ok := ParseName(name)
		if !ok {
			t.Fatal(name)
		}
		return Repository{Address: a, Provider: p}
	}
	for _, c := range []struct {
		r    Repository
		want string
	}{
		{at("github.com/acme/shop", integration.ProviderGitHub), "https://github.com/acme/shop/blob/" + commit + "/src/a%20b.py#L10"},
		{at("git.example.com:8443/team/shop", integration.ProviderGitLab), "https://git.example.com:8443/team/shop/-/blob/" + commit + "/src/a%20b.py#L10"},
		{at("bitbucket.org/acme/shop", integration.ProviderBitbucket), "https://bitbucket.org/acme/shop/src/" + commit + "/src/a%20b.py#lines-10"},
		{at("git.example.com/team/shop", integration.ProviderBitbucket), ""},
		{at("dev.azure.com/acme/web/shop", integration.ProviderAzureDevOps), "https://dev.azure.com/acme/web/_git/shop?path=%2Fsrc%2Fa%20b.py&version=GC" + commit + "&line=10"},
		{at("git.example.com/team/shop", ""), ""},
	} {
		if got := c.r.WebURL(commit, "src/a b.py", 10); got != c.want {
			t.Errorf("%s: %q, want %q", c.r.Name(), got, c.want)
		}
	}
	r := at("github.com/acme/shop", integration.ProviderGitHub)
	if got := r.WebURL(commit, "a.py", 0); strings.Contains(got, "#") || got == "" {
		t.Errorf("a line that is not known: %q", got)
	}
	for _, file := range []string{"", "../x", "a/../../x", "a/./b", "/etc/passwd", "a//b", "a?b", "a#b", "a%2fb", `a\b`, "a\nb"} {
		if got := r.WebURL(commit, file, 10); got != "" {
			t.Errorf("%q: %q", file, got)
		}
	}
	if r.WebURL("main", "a.py", 10) != "" || r.WebURL(commit, "a.py", -1) != "" {
		t.Error("an address with a branch or a line below zero")
	}
}
