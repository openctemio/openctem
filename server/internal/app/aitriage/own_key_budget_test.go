package aitriage

// Who pays for a call decides which number it counts for and which stop holds
// (docs/architecture/ai-triage.md).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// keyHarness is a triage harness with a budget: the platform's number is 2000.
func keyHarness(t *testing.T, mode tenant.AIMode) (*egressHarness, *memBudget) {
	t.Helper()
	h := newEgressHarness(t)
	h.ai.s.Mode, h.ai.s.Provider, h.ai.s.APIKey = mode, tenant.LLMProviderOpenAI, "ciphertext"
	mem := &memBudget{limit: 2000, used: map[shared.ID]int64{}}
	h.svc.SetBudgetService(NewBudgetService(mem, BudgetServiceConfig{Enabled: true, DefaultTokensPerMonth: 2000}, logger.NewNop()))
	return h, mem
}

// triageOnce processes one queued finding and returns its row.
func triageOnce(t *testing.T, h *egressHarness) (*aitriagedom.TriageResult, error) {
	t.Helper()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	row := h.pendingRow(t, f)
	err := h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(context.Background(), true), row.ID(), h.tenantID, f.ID())
	return row, err
}

func TestAIBudget_OwnKeyIsNotCounted(t *testing.T) {
	h, mem := keyHarness(t, tenant.AIModeBYOK)
	mem.used[h.tenantID] = 5000 // past the platform's number

	row, err := triageOnce(t, h)
	require.NoError(t, err, row.ErrorMessage())
	require.Equal(t, 1, h.llm.calls)
	require.Equal(t, int64(5000), mem.used[h.tenantID], "the platform's used number does not rise")
	require.Equal(t, int64(20), mem.own[h.tenantID])
}

func TestAIBudget_PlatformKeyStillStops(t *testing.T) {
	h, mem := keyHarness(t, tenant.AIModePlatform)

	_, err := triageOnce(t, h)
	require.NoError(t, err)
	require.Equal(t, int64(20), mem.used[h.tenantID])

	mem.used[h.tenantID] = 5000
	row, err := triageOnce(t, h)
	require.ErrorIs(t, err, aitriagedom.ErrTriageFailed)
	require.Equal(t, FailBudgetExhausted, row.ErrorMessage())
	require.Equal(t, 1, h.llm.calls, "no call past the cap")
}

// The payer is the one of the connection the call went out on, not of the
// settings as they are when the answer is booked.
func TestAIBudget_PayerFollowsProviderUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to tenant.AIMode
		platform int64
	}{
		"own to platform": {tenant.AIModeBYOK, tenant.AIModePlatform, 0},
		"platform to own": {tenant.AIModePlatform, tenant.AIModeBYOK, 20},
	} {
		t.Run(name, func(t *testing.T) {
			h, mem := keyHarness(t, tc.from)
			h.llm.during = func() {
				h.ai.mu.Lock()
				defer h.ai.mu.Unlock()
				h.ai.s.Mode = tc.to
			}
			_, err := triageOnce(t, h)
			require.NoError(t, err)
			require.Equal(t, tc.platform, mem.used[h.tenantID])
		})
	}
}

// The organization's own stop holds for its own key only, and says whose it is.
func TestAIBudget_OwnStopStops(t *testing.T) {
	h, mem := keyHarness(t, tenant.AIModeBYOK)
	mem.ownLimit = 1_000_000

	_, err := triageOnce(t, h)
	require.NoError(t, err)
	mem.own[h.tenantID] = mem.ownLimit // the month's own tokens are used up
	row, err := triageOnce(t, h)
	require.ErrorIs(t, err, aitriagedom.ErrTriageFailed)
	require.Equal(t, FailOwnLimit, row.ErrorMessage())
	require.Equal(t, 1, h.llm.calls, "no call past the organization's own stop")
}

// Reaching the own stop, or a failing own provider, never moves the call to the
// platform's key.
func TestAIBudget_NoSilentSwitchToPlatformKey(t *testing.T) {
	for name, set := range map[string]func(*egressHarness, *memBudget){
		"own stop reached":   func(_ *egressHarness, m *memBudget) { m.ownLimit = 1 },
		"own provider fails": func(h *egressHarness, _ *memBudget) { h.llm.err = llm.ErrContextCanceled },
	} {
		t.Run(name, func(t *testing.T) {
			h, mem := keyHarness(t, tenant.AIModeBYOK)
			set(h, mem)
			_, err := triageOnce(t, h)
			require.Error(t, err)
			require.Zero(t, mem.used[h.tenantID], "nothing was asked of the platform's key")
		})
	}
}
