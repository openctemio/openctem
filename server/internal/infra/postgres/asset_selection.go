package postgres

import (
	"context"
	"errors"

	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

var _ selectionapp.Store = (*AssetRepository)(nil)

var errSelectionNotImplemented = errors.New("asset selection: not implemented")

// SelectionCounts implements assetselection.Store.
func (r *AssetRepository) SelectionCounts(_ context.Context, _ shared.ID, _ *filterspec.Where, _, _ int) (selectionapp.Counts, error) {
	return selectionapp.Counts{}, errSelectionNotImplemented
}

// SelectionMembers implements assetselection.Store.
func (r *AssetRepository) SelectionMembers(_ context.Context, _ *filterspec.Where, _ int) (selectionapp.Members, error) {
	return selectionapp.Members{}, errSelectionNotImplemented
}

// SelectionReferencesExist implements assetselection.Store.
func (r *AssetRepository) SelectionReferencesExist(_ context.Context, _ shared.ID, _ selection.References) (bool, error) {
	return false, errSelectionNotImplemented
}
