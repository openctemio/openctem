package jira

import (
	"context"
	"errors"
	"testing"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type oneAsset struct{ a *asset.Asset }

func (o oneAsset) GetByID(context.Context, shared.ID, shared.ID) (*asset.Asset, error) {
	return o.a, nil
}

type groupKeys struct {
	keys []string
	err  error
}

func (g groupKeys) AssetGroupKeys(context.Context, shared.ID, shared.ID) ([]string, error) {
	return g.keys, g.err
}

// An asset_group rule matches the asset's group by name or id once groups
// are read; without a reader it never matches (the earlier behaviour).
func TestAssetRouteResolver_Groups(t *testing.T) {
	a, err := asset.NewAssetWithTenant(shared.NewID(), "pay.example.com", asset.AssetTypeDomain, asset.CriticalityHigh)
	if err != nil {
		t.Fatal(err)
	}
	group := shared.NewID().String()
	m := appjira.ParseMappingConfig(map[string]any{"ticketing": map[string]any{"routing": []any{
		map[string]any{"match": map[string]any{"asset_group": "Payments"}, "project_key": "PAY"},
		map[string]any{"match": map[string]any{"asset_group": group}, "project_key": "GRP"},
	}}})
	route := func(r *AssetRouteResolver) (string, bool) {
		_, _, groups, err := r.ResolveAssetRoute(context.Background(), shared.NewID(), a.ID())
		if err != nil {
			t.Fatal(err)
		}
		rule, ok := m.RouteFor(appjira.RouteContext{Groups: groups})
		return rule.ProjectKey, ok
	}

	r := NewAssetRouteResolver(oneAsset{a})
	if _, ok := route(r); ok {
		t.Fatal("matched without a group reader")
	}
	r.SetGroupReader(groupKeys{keys: []string{shared.NewID().String(), "payments"}})
	if p, ok := route(r); !ok || p != "PAY" {
		t.Fatalf("by name: %q %v, want PAY", p, ok)
	}
	r.SetGroupReader(groupKeys{keys: []string{group, "other"}})
	if p, ok := route(r); !ok || p != "GRP" {
		t.Fatalf("by id: %q %v, want GRP", p, ok)
	}
	r.SetGroupReader(groupKeys{err: errors.New("db down")})
	if _, _, _, err := r.ResolveAssetRoute(context.Background(), shared.NewID(), a.ID()); err == nil {
		t.Fatal("a failed group read was hidden")
	}
}
