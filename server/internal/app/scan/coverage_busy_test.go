package scan

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// activeRunRepo says the scan already has an active run.
type activeRunRepo struct{ scanrun.RunRepository }

func (activeRunRepo) CountActiveByScanID(context.Context, shared.ID) (int, error) { return 1, nil }

// A batch started while the capability's previous run is active still tells
// the caller what the gate refused: only the allowed targets wait.
func TestStartCoverage_BusyReturnsTheRefusals(t *testing.T) {
	const excluded = "excluded.example.com"
	svc := &Service{
		scanRepo:        uniqueNameRepo{newMockScanRepository()},
		runRepo:         activeRunRepo{},
		scopeExclusions: &stubExclusions{values: map[string]bool{excluded: true}},
		actScope:        &stubActScope{}, attributionGate: &stubGate{}, logger: logger.NewNop(),
	}
	res, err := svc.StartCoverage(context.Background(), CoverageInput{
		TenantID: shared.NewID(), Capability: "probe.http",
		Targets: []string{"a.example.com", excluded},
	})
	require.ErrorIs(t, err, ErrCoverageBusy)
	require.NotNil(t, res)
	assert.Nil(t, res.RunID, "nothing is started")
	assert.Empty(t, res.Kept, "nothing is queued")
	require.Len(t, res.Refused, 1)
	assert.Equal(t, excluded, res.Refused[0].Target)
}
