package jira

import (
	"context"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// assetReader is the narrow slice of the asset repository the route resolver
// needs — just enough to read a finding's asset for routing.
type assetReader interface {
	GetByID(ctx context.Context, tenantID, assetID shared.ID) (*asset.Asset, error)
}

// assetGroupReader lists the asset groups of one of the tenant's assets,
// each by id and by lower-cased name.
type assetGroupReader interface {
	AssetGroupKeys(ctx context.Context, tenantID, assetID shared.ID) ([]string, error)
}

// AssetRouteResolver supplies a finding's asset attributes (scope,
// criticality, asset groups) so ticketing routing rules can match on them.
// It implements appjira.AssetRouteResolver by loading the asset and, when a
// group reader is set, its asset groups: a rule's asset_group value matches
// a group's id or its name.
type AssetRouteResolver struct {
	assets assetReader
	groups assetGroupReader
}

// SetGroupReader wires the asset group lookup (nil: groups are empty, so an
// asset_group rule never matches).
func (r *AssetRouteResolver) SetGroupReader(g assetGroupReader) { r.groups = g }

// NewAssetRouteResolver builds the resolver from the asset repository.
func NewAssetRouteResolver(assets assetReader) *AssetRouteResolver {
	return &AssetRouteResolver{assets: assets}
}

var _ appjira.AssetRouteResolver = (*AssetRouteResolver)(nil)

// ResolveAssetRoute returns the asset's scope + criticality for routing. Groups
// are returned empty for now (see type doc).
func (r *AssetRouteResolver) ResolveAssetRoute(ctx context.Context, tenantID, assetID shared.ID) (scope, criticality string, groups []string, err error) {
	a, err := r.assets.GetByID(ctx, tenantID, assetID)
	if err != nil {
		return "", "", nil, err
	}
	if r.groups != nil {
		if groups, err = r.groups.AssetGroupKeys(ctx, tenantID, assetID); err != nil {
			return "", "", nil, err
		}
	}
	return string(a.Scope()), string(a.Criticality()), groups, nil
}

var _ appjira.AssetNameResolver = (*AssetRouteResolver)(nil)

// AssetName returns the name of the finding's asset (tenant-scoped read), for
// the ticket summary's target.
func (r *AssetRouteResolver) AssetName(ctx context.Context, tenantID, assetID shared.ID) (string, error) {
	a, err := r.assets.GetByID(ctx, tenantID, assetID)
	if err != nil {
		return "", err
	}
	return a.Name(), nil
}
