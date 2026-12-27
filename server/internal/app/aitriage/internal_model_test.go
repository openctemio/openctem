package aitriage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// changedFactory answers that the model changed while the provider was built.
type changedFactory struct{}

func (changedFactory) CreateProviderForTenant(string, tenant.AISettings) (llm.Provider, error) {
	return nil, llm.ErrConnectionChanged
}

// docs/specs/ai-internal-platform-model.md, R5, scenario 8: when the platform's
// model changed while a triage was prepared, nothing is sent and the triage is
// tried again with the settings as they are then, whether it shows when the
// provider is built or right before the call. Without another try it fails.
func TestAITriage_ModelChangedIsTriedAgain(t *testing.T) {
	for name, factory := range map[string]ProviderFactory{
		"when built":            changedFactory{},
		"right before the call": fakeFactory{p: &fakeLLM{err: llm.ErrConnectionChanged}},
	} {
		for _, left := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				h, _, f, row := maskHarness(t, &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg})
				h.svc.llmFactory = factory
				err := h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(context.Background(), left), row.ID(), h.tenantID, f.ID())
				if left {
					require.ErrorIs(t, err, aitriagedom.ErrTriageRetry)
					require.Equal(t, aitriagedom.TriageStatusPending, row.Status())
					return
				}
				require.ErrorIs(t, err, aitriagedom.ErrTriageFailed)
				require.Equal(t, aitriagedom.TriageStatusFailed, row.Status())
				require.Equal(t, FailUnavailable, row.ErrorMessage())
			})
		}
	}
}

// A run of the queue is prepared again at once and loses no try: nothing was
// sent, and it is no failure of the provider.
func TestAITriage_ModelChangedCostsAQueuedRunNoTry(t *testing.T) {
	for name, factory := range map[string]ProviderFactory{
		"when built":            changedFactory{},
		"right before the call": fakeFactory{p: &fakeLLM{err: llm.ErrConnectionChanged}},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, f, row := maskHarness(t, &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg})
			h.svc.llmFactory = factory
			ctx := aitriagedom.WithClaim(context.Background(), aitriagedom.ClaimedRun{Run: row.ID(), Tenant: h.tenantID, Finding: f.ID()})
			err := h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(ctx, false), row.ID(), h.tenantID, f.ID())
			var wait *aitriagedom.WaitsError
			require.ErrorAs(t, err, &wait)
			require.Equal(t, connectionChangedRetry, wait.After)
			require.Empty(t, wait.Reason)
			require.NotEqual(t, aitriagedom.TriageStatusFailed, row.Status())
		})
	}
}
