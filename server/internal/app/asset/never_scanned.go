package asset

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// NeverScannedReader counts, per asset group or business unit, the assets in
// a data scope that were never scanned (*postgres.AssetLastScanRepository).
type NeverScannedReader interface {
	NeverScannedInGroups(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID) (map[shared.ID]int, error)
	NeverScannedInUnits(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID) (map[shared.ID]int, error)
}

// SetNeverScanned wires the reader.
func (s *AssetGroupService) SetNeverScanned(r NeverScannedReader) { s.scans = r }

// SetNeverScanned wires the reader.
func (s *BusinessUnitService) SetNeverScanned(r NeverScannedReader) { s.scans = r }

// NeverScanned counts, per group, the caller's assets in it that were never
// scanned. nil when it cannot be told: the caller then says so instead of
// calling the group fine.
func (s *AssetGroupService) NeverScanned(ctx context.Context, tenantIDStr string, ids []shared.ID) map[shared.ID]int {
	if s.scans == nil || len(ids) == 0 {
		return nil
	}
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err == nil {
		var m map[shared.ID]int
		if m, err = s.scans.NeverScannedInGroups(ctx, tenantID, scope, ids); err == nil {
			return m
		}
	}
	s.logger.Warn("assets never scanned not counted for groups", "error", err)
	return nil
}

// NeverScanned is AssetGroupService.NeverScanned for business units.
func (s *BusinessUnitService) NeverScanned(ctx context.Context, tenantIDStr string, ids []shared.ID) map[shared.ID]int {
	if s.scans == nil || len(ids) == 0 {
		return nil
	}
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil
	}
	scope, err := s.resolveScope(ctx, tenantID)
	if err == nil {
		var m map[shared.ID]int
		if m, err = s.scans.NeverScannedInUnits(ctx, tenantID, scope, ids); err == nil {
			return m
		}
	}
	s.logger.Warn("assets never scanned not counted for business units", "error", err)
	return nil
}
