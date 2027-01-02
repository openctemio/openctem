package compliance

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SetDataScope wires the data scope the finding counts are read under.
func (s *ComplianceService) SetDataScope(e *datascope.Enforcer) {
	s.dataScope = e
}

// OpenFindingCounts counts, per control, the open findings mapped to it that
// the caller may see: their data scope and the pentest member rule. A control
// with none is absent from the map. It fails closed when no data scope is
// wired.
func (s *ComplianceService) OpenFindingCounts(ctx context.Context, tenantID string, controlIDs []shared.ID) (map[shared.ID]int, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if len(controlIDs) == 0 {
		return map[shared.ID]int{}, nil
	}
	scope, err := s.dataScope.ResolveStrict(ctx, tid)
	if err != nil {
		return nil, err
	}
	return s.mappingRepo.CountOpenFindingsByControl(s.dataScope.WithFindingViewer(ctx), tid, controlIDs, scope)
}
