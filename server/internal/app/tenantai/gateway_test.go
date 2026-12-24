package tenantai

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// An organization's own connection through a gateway
// (docs/specs/ai-api-standards.md).

const gatewayURL = "https://93.184.216.34/v1"

func ip(n int) *int { return &n }

// saved is an own connection with a stored key in the Anthropic format.
func saved(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, true)
	_, err := h.svc.Save(context.Background(), h.tid, Update{Source: sp("own"), Provider: sp("anthropic_compatible"),
		BaseURL: sp(gatewayURL), Model: sp("@vendor/fast"), SignIn: sp("Api-Key"), APIKey: sp(secret),
		PerMinute: ip(120), AnswerSeconds: ip(360)}, actx)
	require.NoError(t, err)
	return h
}

func TestGateway_SaveAndShow(t *testing.T) {
	h := saved(t)
	v, err := h.svc.Get(context.Background(), h.tid)
	require.NoError(t, err)
	assert.Equal(t, "anthropic_compatible", v.Provider)
	assert.Equal(t, "@vendor/fast", v.Model)
	assert.Equal(t, "api-key", v.SignIn)
	assert.Equal(t, 120, v.PerMinute)
	assert.Equal(t, 360, v.AnswerSeconds)
	assert.True(t, v.KeySet)

	// 0 takes the default again; the rest stays, the key too.
	v, err = h.svc.Save(context.Background(), h.tid, Update{PerMinute: ip(0), AnswerSeconds: ip(0)}, actx)
	require.NoError(t, err)
	assert.Zero(t, v.PerMinute)
	assert.Zero(t, v.AnswerSeconds)
	assert.True(t, v.KeySet)
	assert.Equal(t, "api-key", v.SignIn)
}

// Scenario 14: a stored key goes nowhere else, saved or tested, on or off.
func TestGateway_KeyAgain(t *testing.T) {
	for name, c := range map[string]Update{
		"address": {BaseURL: sp("https://93.184.216.99/v1")},
		"format":  {Provider: sp("openai_compatible")},
		"sign-in": {SignIn: sp("bearer")},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := saved(t)
			before := h.rep.rows[h.id]
			_, err := h.svc.Save(ctx, h.tid, c, actx)
			require.ErrorIs(t, err, ErrKeyAgain)
			assert.Equal(t, before, h.rep.rows[h.id], "a refused change stores nothing")

			res, err := h.svc.Test(ctx, h.tid, c, actx)
			require.NoError(t, err)
			assert.Equal(t, TestKeyRequired, res.Code)
			assert.Empty(t, h.b.specs, "nothing was sent")

			// Not in use: stored, without the key.
			c.Source = sp("platform")
			v, err := h.svc.Save(ctx, h.tid, c, actx)
			require.NoError(t, err)
			assert.False(t, v.KeySet)

			// With the key it is ready again.
			c.Source, c.APIKey = sp("own"), sp("sk-fake-another-0123456789")
			v, err = h.svc.Save(ctx, h.tid, c, actx)
			require.NoError(t, err)
			assert.True(t, v.KeySet)
		})
	}
}

func TestGateway_NoKeySignIn(t *testing.T) {
	ctx := context.Background()
	h := saved(t)
	res, err := h.svc.Test(ctx, h.tid, Update{SignIn: sp("none"), APIKey: sp(secret)}, actx)
	require.NoError(t, err)
	assert.True(t, res.OK)
	require.Len(t, h.b.specs, 1)
	assert.Empty(t, h.b.specs[0].APIKey, "no key: none is sent")

	v, err := h.svc.Save(ctx, h.tid, Update{SignIn: sp("none")}, actx)
	require.NoError(t, err)
	assert.False(t, v.KeySet, "a key nobody uses is not kept")
}

func TestGateway_SaveRefusals(t *testing.T) {
	for name, c := range map[string]Update{
		"sign-in that steers the request": {SignIn: sp("Host")},
		"sign-in of a cloud's metadata":   {SignIn: sp("Metadata-Flavor")},
		"sign-in with a space":            {SignIn: sp("api key")},
		"requests a minute below":         {PerMinute: ip(-1)},
		"requests a minute above":         {PerMinute: ip(6001)},
		"time too short":                  {AnswerSeconds: ip(9)},
		"time too long":                   {AnswerSeconds: ip(601)},
		"no model":                        {Model: sp("")},
		"plain http":                      {BaseURL: sp("http://93.184.216.34/v1"), APIKey: sp(secret)},
		"private address":                 {BaseURL: sp("https://10.0.0.5/v1"), APIKey: sp(secret)},
	} {
		h := saved(t)
		before := h.rep.rows[h.id]
		_, err := h.svc.Save(context.Background(), h.tid, c, actx)
		assert.ErrorIs(t, err, ErrInvalid, name)
		assert.Equal(t, before, h.rep.rows[h.id], name)
	}
	// A provider with a fixed address has no sign-in of its own.
	h := saved(t)
	v, err := h.svc.Save(context.Background(), h.tid, Update{Provider: sp("openai"), SignIn: sp("bearer"), APIKey: sp(secret)}, actx)
	require.NoError(t, err)
	assert.Empty(t, v.SignIn)
	assert.Empty(t, v.BaseURL)
}

// Scenario 13: the test uses the values on the page and says what is missing.
func TestGateway_Test(t *testing.T) {
	ctx := context.Background()
	h := saved(t)
	h.b.p.res = &llm.CompletionResponse{Content: "{}", FormatRefused: true, UsageEstimated: true}
	res, err := h.svc.Test(ctx, h.tid, Update{}, actx)
	require.NoError(t, err)
	assert.Equal(t, TestResult{OK: true, Code: TestOK, JSONRefused: true, NoUsage: true, Model: "@vendor/fast", Window: llm.WindowNotChecked}, res)
	require.Len(t, h.b.specs, 1)
	assert.Equal(t, llm.Spec{Provider: "anthropic_compatible", Model: "@vendor/fast", APIKey: secret, BaseURL: gatewayURL,
		SignIn: "api-key", AnswerTime: 6 * time.Minute}, h.b.specs[0])
	assert.True(t, h.b.p.reqs[0].JSONMode)

	_, err = h.svc.Test(ctx, h.tid, Update{SignIn: sp("cookie"), APIKey: sp(secret)}, actx)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Len(t, h.b.specs, 1)

	for want, cause := range map[string]error{
		TestAccessDenied: llm.ErrAccessDenied, TestQuota: llm.ErrQuota, TestWrongAddress: llm.ErrWrongAddress,
		TestNotAnAIAnswer: llm.ErrNotAnAIAnswer, TestCertificate: llm.ErrCertificate, TestNotSupported: llm.ErrNotSupported,
		TestAuthFailed: llm.ErrAuthFailed,
	} {
		h := saved(t)
		h.b.p.err = cause
		res, err := h.svc.Test(ctx, h.tid, Update{}, actx)
		require.NoError(t, err)
		assert.Equal(t, TestResult{Code: want}, res)
	}
}

// R16, R17: the Anthropic format may get real data, for the model shown.
func TestGateway_RealDataIsForOneModel(t *testing.T) {
	ctx := context.Background()
	set := ownModel()
	set.Provider = tenant.LLMProviderAnthropicCompatible
	s, repo, _, tid, _, _ := realDataFixture(t, set)
	in := confirmed
	in.Provider, in.Model = string(set.Provider), "another"
	_, err := s.AllowRealData(ctx, tid.String(), in, actx)
	require.ErrorIs(t, err, tenant.ErrAIConnectionChanged)
	in.Model = "local"
	_, err = s.AllowRealData(ctx, tid.String(), in, actx)
	require.NoError(t, err)
	g := repo.byTenant[tid].Connections[tenant.AIConnectionOwn]
	assert.Equal(t, "local", g.Model)

	conn := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: set.Provider, BaseURL: ownURL, Model: "local"}
	got, err := s.RealData(ctx, tid, conn)
	require.NoError(t, err)
	assert.True(t, got.Allowed)
	conn.Model = "other"
	got, err = s.RealData(ctx, tid, conn)
	require.NoError(t, err)
	assert.False(t, got.Allowed, "another model of the same gateway gets masked data")
}

// Without a model nothing is asked that could be wrong: the person chooses. An address
// that cannot be used reads the same with and without one.
func TestTestWithoutAModel(t *testing.T) {
	h := newHarness(t, true)
	in := Update{Provider: sp("openai_compatible"), BaseURL: sp("https://93.184.216.34/v1"), Model: sp(""), APIKey: sp(secret)}
	res, err := h.svc.Test(context.Background(), h.tid, in, actx)
	require.NoError(t, err)
	assert.Equal(t, TestResult{Code: TestChooseModel}, res)
	assert.Empty(t, h.b.p.reqs)

	for _, address := range []string{"https://nobody.invalid/v1", "https://10.0.0.5/v1", "https://169.254.169.254/v1"} {
		h := newHarness(t, true)
		in.BaseURL = sp(address)
		res, err := h.svc.Test(context.Background(), h.tid, in, actx)
		require.NoError(t, err)
		assert.Equal(t, TestResult{Code: TestBlockedAddress}, res, address)
		assert.Empty(t, h.b.specs, "nothing is called")
	}
	// The stored key goes nowhere else for a list either.
	h = saved(t)
	res, err = h.svc.Test(context.Background(), h.tid, Update{BaseURL: sp("https://93.184.216.99/v1"), Model: sp("")}, actx)
	require.NoError(t, err)
	assert.Equal(t, TestResult{Code: TestKeyRequired}, res)
	assert.Empty(t, h.b.specs)
}

// Scenario 5 of docs/specs/ai-format-search.md: only what was typed is tried in
// another format.
func TestTest_SearchesOnlyWithTypedSecrets(t *testing.T) {
	ctx := context.Background()
	headers := map[string]string{"x-team": "hdr-secret-0123456789"}
	for name, tc := range map[string]struct {
		saved, in Update
		want      bool
	}{
		"stored key":              {Update{}, Update{}, false},
		"typed key":               {Update{}, Update{APIKey: sp("sk-fake-typed-0123456789")}, true},
		"no key":                  {Update{}, Update{SignIn: sp("none")}, true},
		"typed key, old headers":  {Update{Headers: &headers, APIKey: sp(secret)}, Update{APIKey: sp("sk-fake-typed-0123456789")}, false},
		"typed key, same headers": {Update{Headers: &headers, APIKey: sp(secret)}, Update{Headers: &headers, APIKey: sp("sk-fake-typed-0123456789")}, true},
	} {
		h := saved(t)
		_, err := h.svc.Save(ctx, h.tid, tc.saved, actx)
		require.NoError(t, err, name)
		_, err = h.svc.Test(ctx, h.tid, tc.in, actx)
		require.NoError(t, err, name)
		require.NotEmpty(t, h.b.specs, name)
		assert.Equal(t, tc.want, h.b.specs[0].FindFormat, name)
	}
}
