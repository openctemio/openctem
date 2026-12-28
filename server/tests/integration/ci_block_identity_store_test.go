package integration

import (
	"context"
	"net/http"
	"testing"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Ids belong to one connection of one organization: the same ids under
// another organization's connection, or another connection, change nothing.
func TestCIBlock_StaysInItsConnectionAndOrganization(t *testing.T) {
	r := newCIRig(t)
	cfg := r.openTrust(t, r.tenant)
	other := r.openTrust(t, r.other)
	r.admitted(t, "first run", cfg, "shop/demo", "42", "shop", "500")
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"), group("tools"))
	if code, c := r.job(t, other, r.other, "shop/demo", "42", "shop", "500"); code != http.StatusCreated {
		t.Fatalf("another organization: %d %s", code, c)
	}
	if b, err := r.repo.NewRepositoryBlocked(context.Background(), r.other, cfg.ID, cirun.Sighting{Group: "shop", Project: "shop/demo", ProjectID: "42"}, false); err != nil || b.Blocked() {
		t.Fatalf("read across organizations: %+v %v", b, err)
	}
}

// What another organization or another connection learns or forgets changes no
// block here, also when it names this very connection.
func TestCIBlock_OthersCannotChangeIt(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.openTrust(t, r.tenant)
	other := r.openTrust(t, r.other)
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"), project("shop/old"), group("tools"))
	r.blocked(t, "learned", cfg, "shop/old", "41", "shop", "500")
	rows := func() (s string) {
		t.Helper()
		if err := r.db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(n) - 'last_seen' - 'count' ORDER BY kind, name)::text
			FROM ci_trust_new_repositories n WHERE config_id = $1`, cfg.ID.String()).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	change := func(tenant, config shared.ID) {
		t.Helper()
		for b, sg := range map[cirun.RepositoryBlock]cirun.Sighting{
			{Kind: cirun.NewRepoProject, Name: "shop/demo"}: {Group: "shop", Project: "shop/demo", ProjectID: "42", NamespaceID: "500", NamespacePath: "shop"},
			{Kind: cirun.NewRepoGroup, Name: "tools"}:       {Group: "tools", Project: "tools/x", ProjectID: "50", NamespaceID: "900", NamespacePath: "tools"},
		} {
			if err := r.repo.LearnBlocked(ctx, tenant, config, b, sg); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := rows()
	for what, c := range map[string][2]shared.ID{"another organization": {r.other, cfg.ID}, "another connection": {r.other, other.ID}} {
		change(c[0], c[1])
		if err := r.repo.ForgetBlockedIDs(ctx, c[0], c[1]); err != nil {
			t.Fatal(err)
		}
		if got := rows(); got != before {
			t.Errorf("%s changed the blocks\nbefore %s\nafter  %s", what, before, got)
		}
	}
	// The same calls by the organization itself do change them.
	change(r.tenant, cfg.ID)
	learned := rows()
	if learned == before {
		t.Error("the organization's own block learned nothing")
	}
	if err := r.repo.ForgetBlockedIDs(ctx, r.tenant, cfg.ID); err != nil {
		t.Fatal(err)
	}
	if got := rows(); got == learned || got == before {
		t.Error("the organization's own blocks forgot nothing")
	}
}

// The ids are the GitLab's: a connection pointed at another address keeps
// its blocked paths and forgets the ids, which mean other projects there.
func TestCIBlock_AnotherAddressForgetsIDs(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.openTrust(t, r.tenant)
	r.admitted(t, "first run", cfg, "shop/demo", "42", "shop", "500")
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"), group("tools"))
	r.blocked(t, "group run", cfg, "tools/x", "50", "tools", "900")
	cur, _ := r.repo.GetTrustConfig(ctx, r.tenant, cfg.ID)
	if _, err := r.svc.UpdateTrustConfig(ctx, r.tenant, cfg.ID, cirunapp.TrustConfigInput{Name: cur.Name, Issuer: "https://gitlab-2.example.com",
		Audience: cur.Audience, Rules: cur.Rules}, cirunapp.Actor{Email: "admin@acme.test"}); err != nil {
		t.Fatal(err)
	}
	check := func(s cirun.Sighting, want bool) {
		t.Helper()
		b, err := r.repo.NewRepositoryBlocked(ctx, r.tenant, cfg.ID, s, false)
		if err != nil || b.Blocked() != want {
			t.Fatalf("%+v: blocked=%v %v, want %v", s, b.Blocked(), err, want)
		}
	}
	check(cirun.Sighting{Group: "shop", Project: "shop/demo", ProjectID: "7"}, true)
	check(cirun.Sighting{Group: "a", Project: "a/b", ProjectID: "42", NamespaceID: "1"}, false)
	check(cirun.Sighting{Group: "a", Project: "a/b", ProjectID: "50", NamespaceID: "900"}, false)
}

// A run with no project id is refused for its path only, and an empty id
// never matches a block without one.
func TestCIBlock_EmptyIDNeverMatches(t *testing.T) {
	r := newCIRig(t)
	cfg := r.openTrust(t, r.tenant)
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"), group("tools"))
	b, err := r.repo.NewRepositoryBlocked(context.Background(), r.tenant, cfg.ID, cirun.Sighting{Group: "a", Project: "a/b"}, false)
	if err != nil || b.Blocked() {
		t.Fatalf("empty ids matched: %+v %v", b, err)
	}
}

// The list says under which path a blocked project or group last ran.
func TestCIBlock_ListShowsTheCurrentPath(t *testing.T) {
	r := newCIRig(t)
	cfg := r.openTrust(t, r.tenant)
	r.admitted(t, "first run", cfg, "shop/demo", "42", "shop", "500")
	r.admitted(t, "group run", cfg, "tools/x", "50", "tools", "900")
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"), group("tools"))
	r.blocked(t, "renamed", cfg, "shop/demo-2", "42", "shop", "500")
	r.blocked(t, "group renamed", cfg, "kit/x", "50", "kit", "900")
	list, err := r.svc.ListNewRepositories(context.Background(), r.tenant, cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, row := range list.Rows {
		if row.State == cirun.NewRepoBlocked {
			got[row.Name] = row.SeenAs
		}
	}
	if got["shop/demo"] != "shop/demo-2" || got["tools"] != "kit" || len(got) != 2 {
		t.Fatalf("blocked rows: %v", got)
	}
}
