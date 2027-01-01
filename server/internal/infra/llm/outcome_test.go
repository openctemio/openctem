package llm

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type ends struct {
	Provider
	err error
}

func (e ends) Complete(context.Context, CompletionRequest) (*CompletionResponse, error) {
	return nil, e.err
}

// What a call says about its connection is reported; what says nothing about it
// is not.
func TestOutcome_ReportsWhatConcernsTheConnection(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want []Refusal
	}{
		"answered":           {nil, []Refusal{RefusalNone}},
		"no credit":          {fmt.Errorf("%w: 402", ErrQuota), []Refusal{RefusalCredit}},
		"key refused":        {ErrAuthFailed, []Refusal{RefusalKey}},
		"account refused":    {ErrAccessDenied, []Refusal{RefusalKey}},
		"model gone":         {ErrModelNotAvailable, []Refusal{RefusalModel}},
		"question declined":  {ErrRefused, nil},
		"provider away":      {ErrUnavailable, nil},
		"too many requests":  {ErrRateLimited, nil},
		"no answer in time":  {ErrTimeout, nil},
		"question too large": {ErrInputTooLarge, nil},
	} {
		f := &Factory{}
		var got []Refusal
		f.SetOutcome(func(_ context.Context, o Outcome) { got = append(got, o.Refusal) })
		p, _ := f.observed(ends{err: tc.err}, nil, "platform", "")
		_, _ = p.Complete(context.Background(), CompletionRequest{})
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: reported %q, want %q", name, got, tc.want)
		}
	}
}

// The platform's connection names no organization; an organization's own key
// names its organization.
func TestOutcome_ConnectionOfAProvider(t *testing.T) {
	f := NewFactory(config.AITriageConfig{PlatformProvider: string(ProviderTypeClaude), AnthropicAPIKey: "k"})
	of := func(s tenant.AISettings) *observedProvider {
		t.Helper()
		p, err := f.CreateProviderForTenant("11111111-1111-1111-1111-111111111111", s)
		if err != nil {
			t.Fatal(err)
		}
		o, ok := p.(*observedProvider)
		if !ok {
			t.Fatalf("%T is not observed", p)
		}
		return o
	}
	if o := of(tenant.AISettings{Mode: tenant.AIModePlatform}); o.tenantID != "" || o.conn != platformBudgetScope {
		t.Errorf("platform: %q of organization %q", o.conn, o.tenantID)
	}
	f = NewFactoryWithEncryption(f.platformConfig, plain{})
	o := of(tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderClaude, APIKey: "k"})
	if o.tenantID != "11111111-1111-1111-1111-111111111111" || o.conn == platformBudgetScope {
		t.Errorf("own key: %q of organization %q", o.conn, o.tenantID)
	}
}

type plain struct{}

func (plain) EncryptString(s string) (string, error) { return s, nil }
func (plain) DecryptString(s string) (string, error) { return s, nil }
