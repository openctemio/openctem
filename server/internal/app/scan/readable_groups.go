package scan

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// GroupReader says whether the caller may read an asset group of the tenant
// (*asset.AssetGroupService): shared.ErrNotFound for a group that does not
// exist, one of another organization and one outside the caller's data scope.
type GroupReader interface {
	RequireReadable(ctx context.Context, tenantID string, groupID shared.ID) error
}

// SetGroupReader limits the asset groups a scan, a preview or an approval
// preview may name to those the caller can read. Without it only the
// organization is checked.
func (s *Service) SetGroupReader(r GroupReader) { s.groupReader = r }

// errAssetGroupNotFound is the one answer for a group the caller cannot use:
// it does not say whether the id exists.
var errAssetGroupNotFound = fmt.Errorf("%w: asset group not found", shared.ErrNotFound)

// RequireReadableGroup refuses, always with errAssetGroupNotFound, an asset
// group that does not exist, belongs to another organization or is not
// readable by the caller. Any other failure refuses too.
func (s *Service) RequireReadableGroup(ctx context.Context, tenantID, groupID shared.ID) error {
	if s.assetGroupRepo == nil {
		return errAssetGroupNotFound
	}
	ag, err := s.assetGroupRepo.GetByID(ctx, groupID)
	switch {
	case errors.Is(err, shared.ErrNotFound) || (err == nil && ag == nil):
		return errAssetGroupNotFound
	case err != nil:
		return fmt.Errorf("load the asset group: %w", err)
	case ag.TenantID() != tenantID:
		s.logger.Warn("SECURITY: cross-tenant asset group access attempt",
			"tenant_id", tenantID.String(), "asset_group_tenant_id", ag.TenantID().String())
		return errAssetGroupNotFound
	}
	if s.groupReader == nil {
		return nil
	}
	if err := s.groupReader.RequireReadable(ctx, tenantID.String(), groupID); err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return errAssetGroupNotFound
		}
		return fmt.Errorf("check the asset group: %w", err)
	}
	return nil
}

// newGroups returns the ids of raw that sc does not have yet: an edit that
// sends a scan's stored groups back keeps them, whoever added them.
func newGroups(sc *scan.Scan, raw []string) []string {
	stored := map[string]bool{}
	for _, g := range scanGroupIDs(sc) {
		stored[g.String()] = true
	}
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		if parsed, err := shared.IDFromString(id); err != nil || !stored[parsed.String()] {
			out = append(out, id)
		}
	}
	return out
}
