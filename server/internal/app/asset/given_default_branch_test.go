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
			a, err := assetdom.NewAssetWithTenant(shared.NewID(), "shop", assetdom.AssetTypeRepository, assetdom.CriticalityMedium)
			if err != nil {
				t.Fatal(err)
			}
			a.SetProvider(assetdom.ProviderGitLab)
			a.SetExternalID("42")
			ext, err := assetdom.NewRepositoryExtension(a.ID(), acme, assetdom.RepoVisibilityPrivate)
			if err != nil {
				t.Fatal(err)
			}
			ext.SetWebURL(c.storedURL)
			if got := sameRepository(a, ext, CreateRepositoryAssetInput{Provider: "gitlab", ExternalID: "42", FullName: c.path, WebURL: c.url}); got != c.want {
				t.Errorf("the same repository: %v, want %v", got, c.want)
			}
		})
	}
}
