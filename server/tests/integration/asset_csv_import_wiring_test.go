package integration

import (
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// wiredImporter is the importer as the server wires it: the asset service with
// its data scope and attribute sources, and the organization's exclusions.
func wiredImporter(t *testing.T, pg *postgres.DB, repo assetdom.Repository) (*assetapp.AssetImportService, *assetapp.AssetService) {
	t.Helper()
	assets := assetapp.NewAssetService(repo, logger.NewNop())
	wireAdminDataScope(t, pg, assets)
	assets.SetAttributeSources(postgres.NewAssetAttributeSourceRepository(pg), postgres.NewTenantRepository(pg))
	assets.SetStateHistoryRepository(postgres.NewAssetStateHistoryRepository(pg))
	imp := assetapp.NewAssetImportService(repo, logger.NewNop())
	imp.SetAssetService(assets)
	imp.SetExclusions(scopeService(pg.DB))
	return imp, assets
}
