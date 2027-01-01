package handler

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/confirmedrepo"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// confirmedFake confirms everything that is asked, for one organization.
type confirmedFake struct {
	tenant string
	err    error
	asked  int
}

func (c *confirmedFake) Confirmed(_ context.Context, tenant shared.ID, names map[shared.ID]string) (map[shared.ID]confirmedrepo.Repository, error) {
	c.asked++
	out := map[shared.ID]confirmedrepo.Repository{}
	for id, name := range names {
		if a, ok := confirmedrepo.ParseName(name); ok && tenant.String() == c.tenant {
			out[id] = confirmedrepo.Repository{Address: a, Provider: integration.ProviderGitLab}
		}
	}
	return out, c.err
}

// Not confirmed, not visible and another organization are one answer: all three
// are a repository that Confirmed does not return (internal/app/confirmedrepo).
func TestCodeAccess_SourceOnlyForConfirmedRepository(t *testing.T) {
	ask := func(c mcpConfirmedRepositories, args string) map[string]any {
		h, _, _ := codeHandler(t, "app/db.py")
		if c != nil {
			h.SetConfirmedRepositories(c)
		}
		out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", args)
		if failed {
			t.Fatalf("%v", out)
		}
		a, _ := out["code_access"].(map[string]any)
		return a
	}
	yes := &confirmedFake{tenant: detailsTenant}
	a := ask(yes, withCode)
	source, _ := a["source"].(map[string]any)
	fetch, _ := a["fetch"].(map[string]any)
	if source["provider"] != "gitlab" || source["host"] != "git.example.com" || source["project"] != "team/shop" ||
		source["web_url"] != "https://"+codeRepo+"/-/blob/0123456789abcdef0123456789abcdef01234567/app/db.py#L14" || fetch["url"] != "https://"+codeRepo+".git" {
		b, _ := json.Marshal(a)
		t.Errorf("confirmed: %s", b)
	}
	claim := ask(nil, withCode)
	if claim["source"] != nil || claim["fetch"] != nil || claim["say"] != "The repository in this finding is only a claim of a report." {
		t.Errorf("a claim: %v", claim)
	}
	for name, c := range map[string]*confirmedFake{"another organization": {tenant: shared.NewID().String()}, "not readable": {tenant: detailsTenant, err: errors.New("down")}} {
		if got := ask(c, withCode); !reflect.DeepEqual(got, claim) {
			t.Errorf("%s: %v, want %v", name, got, claim)
		}
	}
	yes.asked = 0
	if ask(yes, `{`+findingArg+`,"include":["location"]}`); yes.asked != 0 {
		t.Error("looked up without the evidence asked")
	}
}
