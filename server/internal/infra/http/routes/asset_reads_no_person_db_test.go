package routes

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A read that names no person reads no asset, in the list and in every count
// beside it: what does not say who asks is never answered as everybody. The
// platform's own work says it is an administrator and keeps its answer.
func TestAssetReads_WithoutAPersonShowNothing_DB(t *testing.T) {
	h := newDSHarness(t)
	db := &postgres.DB{DB: h.db}
	// A property is offered as a filter from two assets on.
	h.exec(`UPDATE assets SET properties = '{"environment": "staging"}', tags = '{no-person-tag}' WHERE id IN ($1, $2)`, h.assetA.String(), h.assetB.String())
	h.exec(`INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, category, first_seen, last_seen)
		VALUES ($1, $2, 'nginx', 'nginx', 'web_server', now(), now())`, h.tenant.String(), h.assetA.String())

	svc := asset.NewAssetService(postgres.NewAssetRepository(db), logger.NewNop())
	svc.SetAccessControlRepository(postgres.NewAccessControlRepository(db))
	svc.SetTechnologyFacets(postgres.NewAssetTechnologyRepository(db))
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, logger.NewNop()))

	tenant := h.tenant.String()
	reads := map[string]func(ctx context.Context, admin bool) (int, error){
		"list": func(ctx context.Context, admin bool) (int, error) {
			res, err := svc.ListAssets(ctx, asset.ListAssetsInput{TenantID: tenant, IsAdmin: admin, Page: 1, PerPage: 100})
			return len(res.Data) + int(res.Total), err
		},
		"stats": func(ctx context.Context, admin bool) (int, error) {
			stats, err := svc.GetAssetStats(ctx, tenant, "", admin, nil, nil, nil, "", nil, "")
			if err != nil {
				return 0, err
			}
			return stats.Total, nil
		},
		"tags": func(ctx context.Context, admin bool) (int, error) {
			tags, err := svc.ListTags(ctx, tenant, "", admin, assetdom.TagListQuery{IncludeSystem: true})
			return len(tags.Tags), err
		},
		"property facets": func(ctx context.Context, admin bool) (int, error) {
			facets, err := svc.GetPropertyFacets(ctx, tenant, "", admin, nil, "")
			return len(facets), err
		},
		"overview": func(ctx context.Context, admin bool) (int, error) {
			rows, err := svc.GetInventoryOverview(ctx, tenant, "", admin)
			return len(rows), err
		},
		"technology facets": func(ctx context.Context, admin bool) (int, error) {
			facets, err := svc.TechnologyFacets(ctx, tenant, "", admin, "", "", 50)
			return len(facets), err
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), middleware.TenantIDKey, tenant)
			if n, err := read(ctx, false); err != nil || n != 0 {
				t.Errorf("without a person: %d shown, %v", n, err)
			}
			if n, err := read(context.WithValue(ctx, middleware.IsAdminKey, true), true); err != nil || n == 0 {
				t.Errorf("the platform's own read: %d shown, %v", n, err)
			}
		})
	}
}
