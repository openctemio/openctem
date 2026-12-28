package tenantai

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Reading only the names of the models: docs/specs/ai-model-field.md.

// Nothing is asked, and the model on the form plays no part, even one that cannot be saved.
func TestModelsOnly(t *testing.T) {
	h := newHarness(t, true)
	res, err := h.svc.Test(t.Context(), h.tid, Update{Provider: sp("openai"), Model: sp("half a na"), APIKey: sp(secret), ModelsOnly: true}, actx)
	require.NoError(t, err)
	assert.Equal(t, TestResult{Code: TestChooseModel}, res)
	require.Len(t, h.b.specs, 1)
	assert.True(t, h.b.specs[0].ModelsOnly)
	assert.False(t, h.b.specs[0].AllowPrivate)
	assert.Empty(t, h.b.p.reqs, "no question is sent")
}

// Scenarios 4 and 5: the key and address rules of a test.
func TestModelsOnlyKeepsTheRules(t *testing.T) {
	h := newHarness(t, true)
	ctx := context.Background()
	_, err := h.svc.Save(ctx, h.tid, Update{Source: sp("own"), Provider: sp("openai_compatible"), BaseURL: sp("https://93.184.216.34/v1"), Model: sp("m"), APIKey: sp(secret)}, actx)
	require.NoError(t, err)
	for want, in := range map[string]Update{
		TestKeyRequired:    {BaseURL: sp("https://93.184.216.99/v1")},
		TestBlockedAddress: {BaseURL: sp("https://10.0.0.5/v1"), APIKey: sp(secret)},
	} {
		h.restLimits()
		in.ModelsOnly = true
		res, err := h.svc.Test(ctx, h.tid, in, actx)
		require.NoError(t, err)
		assert.Equal(t, TestResult{Code: want}, res)
	}
	h.restLimits()
	res, err := h.svc.Test(ctx, h.tid, Update{Provider: sp("openai"), ModelsOnly: true}, actx)
	require.NoError(t, err)
	assert.Equal(t, TestKeyRequired, res.Code)
	assert.Empty(t, h.b.specs, "nothing is called")

	// The saved destination: the stored key is used.
	h.restLimits()
	_, err = h.svc.Test(ctx, h.tid, Update{ModelsOnly: true}, actx)
	require.NoError(t, err)
	require.Len(t, h.b.specs, 1)
	assert.Equal(t, secret, h.b.specs[0].APIKey)

	// Forbidden own providers stay forbidden.
	closed := newHarness(t, false)
	_, err = closed.svc.Test(ctx, closed.tid, Update{Provider: sp("openai"), APIKey: sp(secret), ModelsOnly: true}, actx)
	require.ErrorIs(t, err, ErrOwnProviderNotAllowed)
}

// Scenario 6.
func TestModelsOnlySharesTheLimit(t *testing.T) {
	h := newHarness(t, true)
	in := Update{Provider: sp("openai"), APIKey: sp(secret)}
	for i := range 3 {
		in.ModelsOnly = i%2 == 0
		_, err := h.svc.Test(t.Context(), h.tid, in, actx)
		require.NoError(t, err)
	}
	in.ModelsOnly = true
	_, err := h.svc.Test(t.Context(), h.tid, in, actx)
	require.ErrorIs(t, err, ErrTooManyTests)
}
