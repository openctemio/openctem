package integration

import (
	"context"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// One rule says whether two requests name one repository. An add that lands
// on the stored one, the default branch it moves and the mark in the sync
// dialog must follow it alike.
func TestAddedRepository_OneRule(t *testing.T) {
	const host, elsewhere, path, id = "gitlab.example.com", "git.example.org", "acme/shop", "4711"
	noAddress := func(body map[string]any) map[string]any {
		body["web_url"], body["clone_url"] = "", ""
		return body
	}
	const (
		another = iota // its own asset
		perhaps        // lands on the stored one, which stays as it is
		same
	)
	for _, c := range []struct {
		name            string
		stored, request map[string]any
		forget          bool // the stored one lost its addresses, its name has the host
		want            int
	}{
		{"the same repository", repoRequest(host, path, id), repoRequest(host, path, id), false, same},
		{"the same id on another host", repoRequest(host, path, id), repoRequest(elsewhere, "other/store", id), false, another},
		{"the same path on another host", repoRequest(host, path, id), repoRequest(elsewhere, path, "4712"), false, another},
		{"the same path on another host, known by its name", repoRequest(host, path, id), repoRequest(elsewhere, path, "4712"), true, another},
		{"a host with its own port", repoRequest(host, path, id), repoRequest(host+":8443", path, id), false, another},
		{"the same port on both", repoRequest(host+":8443", path, id), repoRequest(host+":8443", path, id), false, same},
		{"the usual port written out", repoRequest(host, path, id), repoRequest(host+":443", path, id), false, same},
		{"no address in the request", repoRequest(host, path, id), noAddress(repoRequest(host, path, id)), false, perhaps},
		{"no address stored", noAddress(repoRequest(host, path, id)), repoRequest(host, path, id), false, same},
		{"no address on either side", noAddress(repoRequest(host, path, id)), noAddress(repoRequest(host, path, id)), false, same},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newGivenRig(t)
			c.stored["default_branch"], c.stored["default_branch_source"] = "develop", "code_host"
			c.request["default_branch"], c.request["default_branch_source"] = "trunk", "code_host"
			first := r.mustAdd(t, c.stored)["id"]
			stored := r.repo
			if c.forget {
				if _, err := r.db.ExecContext(context.Background(), `UPDATE asset_repositories SET web_url = '', clone_url = '' WHERE asset_id = $1`, first); err != nil {
					t.Fatal(err)
				}
			}
			text := func(key string) string { s, _ := c.request[key].(string); return s }
			marked, err := r.svc.StoredRepositories(context.WithValue(context.Background(), middleware.IsAdminKey, true), r.tenant,
				[]assetapp.HostRepository{{Provider: "gitlab", ID: text("repo_id"), FullName: text("full_name"), WebURL: text("web_url"), CloneURL: text("clone_url")}})
			if err != nil {
				t.Fatal(err)
			}
			if marked[0] != (c.want == same) {
				t.Errorf("the sync dialog says stored: %v", marked[0])
			}
			landed := r.mustAdd(t, c.request)["id"] == first
			if landed != (c.want != another) {
				t.Errorf("the add landed on the stored one: %v", landed)
			}
			r.repo = stored
			if c.want == same {
				r.wantDefault(t, "trunk", "provider")
			} else {
				r.wantDefault(t, "develop", "provider")
			}
		})
	}
}
