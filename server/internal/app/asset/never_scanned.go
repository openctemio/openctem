package asset

import (
	"context"
	"errors"
	"fmt"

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

var errNoScanReader = errors.New("never scanned: no reader")

// NeverScanned counts, per group, the caller's assets in it that were never
// scanned: the groups in ids, or all of them. An error is told to the caller,
// who then says "not known" instead of calling the group fine.
func (s *AssetGroupService) NeverScanned(ctx context.Context, tenantIDStr string, ids ...shared.ID) (map[shared.ID]int, error) {
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	if s.scans == nil {
		return nil, errNoScanReader
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return s.scans.NeverScannedInGroups(ctx, tenantID, scope, ids)
}

// NeverScanned is AssetGroupService.NeverScanned for business units.
func (s *BusinessUnitService) NeverScanned(ctx context.Context, tenantIDStr string, ids ...shared.ID) (map[shared.ID]int, error) {
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	if s.scans == nil {
		return nil, errNoScanReader
	}
	scope, err := s.resolveScope(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return s.scans.NeverScannedInUnits(ctx, tenantID, scope, ids)
}
