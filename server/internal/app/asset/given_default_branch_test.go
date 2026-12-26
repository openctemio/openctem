package asset

import (
	"testing"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Two self-hosted servers of one kind number their repositories alike: an id
// says something only together with its host.
func TestSameRepository_AnIDCountsOnlyAtItsHost(t *testing.T) {
	const acme, other = "acme/shop", "other/shop"
	for _, c := range []struct {
		name, storedURL, url, path string
		want                       bool
	}{
		{"the stored host is not known, another name", "", "https://git.example.com/other/shop", other, false},
		{"the given host is not known, another name", "https://git.example.com/acme/shop", "", other, false},
		{"no host is known, another name", "", "", other, false},
		{"another host, another name", "https://git.example.org/acme/shop", "https://git.example.com/other/shop", other, false},
		{"another host, the same name", "https://git.example.org/acme/shop", "https://git.example.com/acme/shop", acme, false},
		{"the same host, moved there", "https://git.example.com/acme/shop", "https://GIT.example.com/other/shop", other, true},
		{"the stored host is not known, the same name", "", "https://git.example.com/acme/shop", acme, true},
		{"no host is known, the same name", "", "", acme, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			stored := assetdom.RepositoryCandidate{AssetID: shared.NewID(), Name: "shop", FullName: acme, RepoID: "42", Address: c.storedURL, Provider: assetdom.ProviderGitLab}
			k := keyOf(CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: c.path, WebURL: c.url})
			if found, same := k.Match([]assetdom.RepositoryCandidate{stored}); (found != nil) != c.want || same != c.want {
				t.Errorf("found %v, the same repository: %v, want %v", found != nil, same, c.want)
			}
		})
	}
}

func TestRepositoryMatch_TwoServersOnOneMachine(t *testing.T) {
	const gitlab, gitea = "https://git.example.com:8443/acme/shop", "https://git.example.com:3000/other/shop"
	stored := func(change func(*assetdom.RepositoryCandidate)) assetdom.RepositoryCandidate {
		c := assetdom.RepositoryCandidate{AssetID: shared.NewID(), Name: "git.example.com:8443/acme/shop", FullName: "acme/shop",
			RepoID: "42", Provider: assetdom.ProviderGitLab, Address: gitlab}
		if change != nil {
			change(&c)
		}
		return c
	}
	imported := func(c *assetdom.RepositoryCandidate) { // by repository import: no port in the name, no address
		c.Name, c.RepoID, c.Provider, c.Address = "git.example.com/acme/shop", "", "", ""
	}
	for _, c := range []struct {
		name        string
		stored      assetdom.RepositoryCandidate
		in          CreateRepositoryAssetInput
		found, same bool
	}{
		{"the same id at another port", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "other/shop", WebURL: gitea}, false, false},
		{"the same path at another port", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "7", FullName: "acme/shop", WebURL: "https://git.example.com:3000/acme/shop"}, false, false},
		{"the same path without a port", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "acme/shop", WebURL: "https://git.example.com/acme/shop"}, false, false},
		{"the same id of another kind of host", stored(nil), CreateRepositoryAssetInput{Provider: "bitbucket", RepoID: "42", FullName: "other/shop", WebURL: "https://git.example.com:8443/other/shop"}, false, false},
		{"the same id at the same port, moved", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "new/shop", WebURL: "https://git.example.com:8443/new/shop"}, true, true},
		{"the same id, reported by CI without its kind", stored(func(c *assetdom.RepositoryCandidate) { c.Provider = "" }),
			CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "new/shop", WebURL: "https://git.example.com:8443/new/shop"}, true, true},
		{"the usual port written out", stored(func(c *assetdom.RepositoryCandidate) { c.Address = "https://git.example.com/acme/shop" }),
			CreateRepositoryAssetInput{Provider: "gitlab", FullName: "acme/shop", WebURL: "https://git.example.com:443/acme/shop"}, true, true},
		{"an SSH address with its own port", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", FullName: "acme/shop", SSHURL: "ssh://git@git.example.com:2222/acme/shop.git"}, true, true},
		{"a stored SSH address", stored(func(c *assetdom.RepositoryCandidate) { c.Address = "git@git.example.com:acme/shop.git" }),
			CreateRepositoryAssetInput{Provider: "gitlab", FullName: "acme/shop", WebURL: gitlab}, true, true},
		{"an SSH address with the same id and another path", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "other/shop", SSHURL: "git@git.example.com:other/shop.git"}, false, false},
		{"stored by repository import", stored(imported), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "acme/shop", WebURL: gitlab}, true, true},
		{"imported from another host", stored(imported), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "acme/shop", WebURL: "https://git.example.org/acme/shop"}, false, false},
		{"no address given, one stored", stored(nil), CreateRepositoryAssetInput{Provider: "gitlab", RepoID: "42", FullName: "acme/shop"}, true, false},
		{"no address given, one in the stored name", stored(imported), CreateRepositoryAssetInput{Provider: "gitlab", FullName: "acme/shop"}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if found, same := keyOf(c.in).Match([]assetdom.RepositoryCandidate{c.stored}); (found != nil) != c.found || same != c.same {
				t.Errorf("found %v, the same %v; want %v, %v", found != nil, same, c.found, c.same)
			}
		})
	}
	if got := keyOf(CreateRepositoryAssetInput{FullName: "acme/shop", WebURL: gitlab}).Name(); got != "git.example.com:8443/acme/shop" {
		t.Errorf("named %q, want the name CI gives it", got)
	}
}
