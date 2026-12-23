package tenantai

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const gatewayKey = "pk-fake-gateway-9876543210"

func hp(kv ...string) *map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return &out
}

func withHeaders(h *map[string]string) Update {
	return Update{Source: sp("own"), Provider: sp(llm.ProviderOpenAICompatible), BaseURL: sp("https://1.1.1.1/v1"), Model: sp("m"),
		APIKey: sp(secret), Headers: h}
}

// Names are shown, values are encrypted and nowhere else.
func TestHeaders_StoredEncryptedShownByName(t *testing.T) {
	h := newHarness(t, true)
	v, err := h.svc.Save(t.Context(), h.tid, withHeaders(hp("X-Gateway-Key", gatewayKey, "x-route", "a")), actx)
	require.NoError(t, err)
	assert.Equal(t, []string{"x-gateway-key", "x-route"}, v.HeaderNames)
	assert.NotContains(t, fmt.Sprintf("%+v", v), gatewayKey)
	row := h.rep.rows[h.id]
	assert.NotContains(t, fmt.Sprintf("%+v", row), gatewayKey)
	plain, err := h.enc.DecryptString(row.HeadersEnc)
	require.NoError(t, err)
	assert.JSONEq(t, `{"x-gateway-key":"`+gatewayKey+`","x-route":"a"}`, plain)

	// The same ones again change nothing, so the key stays too.
	_, err = h.svc.Save(t.Context(), h.tid, Update{Headers: hp("x-route", "a", "x-gateway-key", gatewayKey)}, actx)
	require.NoError(t, err)
	assert.Equal(t, row.HeadersEnc, h.rep.rows[h.id].HeadersEnc)
	assert.Equal(t, row.APIKey, h.rep.rows[h.id].APIKey)
	// Leaving them out keeps them.
	_, err = h.svc.Save(t.Context(), h.tid, Update{Model: sp("m2")}, actx)
	require.NoError(t, err)
	assert.Equal(t, row.HeadersEnc, h.rep.rows[h.id].HeadersEnc)
}

func TestHeaders_BelongToOneDestination(t *testing.T) {
	h := newHarness(t, true)
	ctx := context.Background()
	_, err := h.svc.Save(ctx, h.tid, withHeaders(hp("x-gateway-key", gatewayKey)), actx)
	require.NoError(t, err)
	stored := h.rep.rows[h.id]
	for name, c := range map[string]struct {
		in   Update
		want error
	}{
		"other address, key given": {Update{BaseURL: sp("https://1.0.0.1/v1"), APIKey: sp(secret)}, ErrHeadersAgain},
		"other sign-in, key given": {Update{SignIn: sp("api-key"), APIKey: sp(secret)}, ErrHeadersAgain},
		"other sign-in, no key":    {Update{SignIn: sp("none")}, ErrHeadersAgain},
		"other format, key given":  {Update{Provider: sp(llm.ProviderAnthropicCompatible), APIKey: sp(secret)}, ErrHeadersAgain},
		"other address, no key":    {Update{BaseURL: sp("https://1.0.0.1/v1"), Headers: hp("x-gateway-key", gatewayKey)}, ErrKeyAgain},
		"other headers, no key":    {Update{Headers: hp("x-gateway-key", "another-value")}, ErrKeyAgain},
		"headers removed, no key":  {Update{Headers: hp()}, ErrKeyAgain},
		"a header that is not one": {Update{Headers: hp("Host", "x"), APIKey: sp(secret)}, ErrInvalid},
		"the header of the key":    {Update{SignIn: sp("x-k"), Headers: hp("X-K", "x"), APIKey: sp(secret)}, ErrInvalid},
	} {
		_, err := h.svc.Save(ctx, h.tid, c.in, actx)
		require.ErrorIs(t, err, c.want, name)
		assert.NotContains(t, err.Error(), gatewayKey, name)
		assert.Equal(t, stored, h.rep.rows[h.id], name)
	}
	// A hosted provider has none.
	v, err := h.svc.Save(ctx, h.tid, Update{Provider: sp("openai"), APIKey: sp(secret), Headers: hp("x-a", "b")}, actx)
	require.NoError(t, err)
	assert.Empty(t, v.HeaderNames)
	assert.Empty(t, h.rep.rows[h.id].HeadersEnc)
}

func TestHeaders_Test(t *testing.T) {
	h := newHarness(t, true)
	ctx := context.Background()
	_, err := h.svc.Save(ctx, h.tid, withHeaders(hp("x-gateway-key", gatewayKey)), actx)
	require.NoError(t, err)

	res, err := h.svc.Test(ctx, h.tid, Update{}, actx)
	require.NoError(t, err)
	require.True(t, res.OK, res.Code)
	require.Len(t, h.b.specs, 1)
	assert.Equal(t, map[string]string{"x-gateway-key": gatewayKey}, h.b.specs[0].Headers)
	assert.Equal(t, secret, h.b.specs[0].APIKey)

	// Stored values go to no other address, with or without the key.
	for _, in := range []Update{
		{BaseURL: sp("https://1.0.0.1/v1"), APIKey: sp(secret)},
		{BaseURL: sp("https://1.0.0.1/v1"), APIKey: sp("")},
		{Headers: hp("x-gateway-key", "another-value")},
	} {
		h.svc.limiters = newHarness(t, true).svc.limiters
		res, err = h.svc.Test(ctx, h.tid, in, actx)
		require.NoError(t, err)
		assert.Equal(t, TestKeyRequired, res.Code)
	}
	assert.Len(t, h.b.specs, 1, "something was sent")
}

// Headers that do not read stop the test; the request does not go without them.
func TestHeaders_ThatDoNotDecrypt(t *testing.T) {
	h := newHarness(t, true)
	h.rep.rows[h.id] = tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: "https://1.1.1.1/v1",
		ModelOverride: "m", HeadersEnc: "AAAA", HeaderNames: []string{"x-a"}}
	res, err := h.svc.Test(t.Context(), h.tid, Update{}, actx)
	require.NoError(t, err)
	assert.Equal(t, TestNotConfigured, res.Code)
	assert.Empty(t, h.b.specs)
}
