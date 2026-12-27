package tenant

import (
	"testing"
	"time"
)

// docs/specs/ai-masking-per-connection.md, R1, R3, R7, R10.
func TestAIMaskingPolicy_RealDataPerConnection(t *testing.T) {
	own := AIConnection{ID: AIConnectionOwn, Provider: LLMProviderOpenAICompatible, BaseURL: "https://llm.example.com/v1"}
	grant := func(c AIConnection, secrets bool) AIMaskingPolicy {
		return AIMaskingPolicy{Connections: map[AIConnectionID]AIRealDataGrant{c.ID: {Provider: c.Provider, BaseURL: c.BaseURL, Secrets: secrets}}}
	}
	if got := (AIMaskingPolicy{}).RealData(own); got.Allowed || got.Secrets {
		t.Errorf("nobody allowed it: %+v", got)
	}
	if got := grant(own, false).RealData(own); !got.Allowed || got.Secrets {
		t.Errorf("real data only: %+v", got)
	}
	if got := grant(own, true).RealData(own); !got.Allowed || !got.Secrets {
		t.Errorf("real data and secrets: %+v", got)
	}
	// The Anthropic format at an own address: the same rules.
	messages := own
	messages.Provider = LLMProviderAnthropicCompatible
	if got := grant(messages, true).RealData(messages); !got.Allowed || !got.Secrets {
		t.Errorf("Anthropic format: %+v", got)
	}
	// One model of a gateway; a permission from before models counted has none.
	named := own
	named.Model = "local"
	p := AIMaskingPolicy{Connections: map[AIConnectionID]AIRealDataGrant{AIConnectionOwn: {Provider: own.Provider, BaseURL: own.BaseURL, Model: "local"}}}
	if !p.RealData(named).Allowed || p.RealData(own).Allowed {
		t.Error("a permission for one model must count for that model only")
	}
	if !grant(own, false).RealData(named).Allowed {
		t.Error("a permission from before models counted must stay")
	}
	other := own
	other.BaseURL = "https://other.example.com/v1"
	hosted := AIConnection{ID: AIConnectionOwn, Provider: LLMProviderClaude}
	for name, c := range map[string]struct {
		granted, used AIConnection
	}{
		"another address":     {own, other},
		"another provider":    {own, hosted},
		"the platform":        {own, AIConnection{ID: AIConnectionPlatform}},
		"a worker":            {own, AIWorkerConnection()},
		"unknown":             {own, AIConnection{}},
		"hosted, stored":      {hosted, hosted},
		"platform, stored":    {AIConnection{ID: AIConnectionPlatform}, AIConnection{ID: AIConnectionPlatform}},
		"worker, stored":      {AIWorkerConnection(), AIWorkerConnection()},
		"zero value, stored":  {AIConnection{}, AIConnection{}},
		"own without address": {AIConnection{ID: AIConnectionOwn, Provider: LLMProviderOpenAICompatible}, AIConnection{ID: AIConnectionOwn, Provider: LLMProviderOpenAICompatible}},
	} {
		p := grant(c.granted, true)
		if got := p.RealData(c.used); got.Allowed || got.Secrets {
			t.Errorf("%s: got %+v, want masked", name, got)
		}
		if mp := p.MaskerPolicyFor(c.used); mp.Real || mp.RealSecrets || !mp.Hosts {
			t.Errorf("%s: masker policy %+v, want every class masked", name, mp)
		}
	}
	// The organization's classes still apply where data is masked.
	p = grant(own, false)
	p.Off = []AIMaskClass{AIMaskIPs}
	if mp := p.MaskerPolicyFor(AIConnection{ID: AIConnectionPlatform}); mp.IPs || !mp.Hosts || mp.Real {
		t.Errorf("platform masker policy = %+v, want today's", mp)
	}
	if mp := p.MaskerPolicyFor(own); !mp.Real || mp.RealSecrets {
		t.Errorf("own masker policy = %+v, want real data without secrets", mp)
	}
}

func TestAISettings_Connection(t *testing.T) {
	now := time.Now()
	s := AISettings{Mode: AIModeBYOK, Provider: LLMProviderOpenAICompatible, BaseURL: "https://llm.example.com/v1"}
	if c := s.Connection(); c != (AIConnection{}) {
		t.Errorf("AI off: %+v, want no connection", c)
	}
	s.EnabledAt = &now
	if c := s.Connection(); c.ID != AIConnectionOwn || c.BaseURL != s.BaseURL || !c.MayHaveRealData() {
		t.Errorf("own: %+v", c)
	}
	s.Mode = AIModePlatform
	if c := s.Connection(); c != (AIConnection{ID: AIConnectionPlatform}) || c.MayHaveRealData() {
		t.Errorf("platform: %+v (an address left from an own provider must not count)", c)
	}
}

// docs/specs/ai-internal-platform-model.md, R3, R4, R7: the platform's model
// may get real data only while the mark the organization chose for is in force.
func TestAIMaskingPolicy_InternalPlatformModel(t *testing.T) {
	now := time.Now()
	s := AISettings{Mode: AIModePlatform, EnabledAt: &now, Internal: AIInternalModel{Mark: "m1", RunBy: "Example IT"}}
	marked := s.Connection()
	if marked != (AIConnection{ID: AIConnectionPlatform, Mark: "m1"}) || !marked.MayHaveRealData() {
		t.Fatalf("marked: %+v", marked)
	}
	p := AIMaskingPolicy{Connections: map[AIConnectionID]AIRealDataGrant{AIConnectionPlatform: {Mark: "m1", Secrets: true}}}
	if got := p.RealData(marked); !got.Allowed || !got.Secrets {
		t.Errorf("chosen for this mark: %+v", got)
	}
	own := AIConnection{ID: AIConnectionOwn, Provider: LLMProviderOpenAICompatible, BaseURL: "https://llm.example.com/v1"}
	for name, c := range map[string]AIConnection{
		"another mark":   {ID: AIConnectionPlatform, Mark: "m2"},
		"no mark":        {ID: AIConnectionPlatform},
		"the own model":  own,
		"own, same mark": {ID: AIConnectionOwn, Mark: "m1"},
		"a worker":       {ID: AIConnectionWorker, Mark: "m1"},
	} {
		if got := p.RealData(c); got.Allowed || got.Secrets {
			t.Errorf("%s: %+v, want masked", name, got)
		}
	}
	if got := (AIMaskingPolicy{}).RealData(marked); got.Allowed {
		t.Errorf("marked, nobody chose: %+v", got)
	}
	// A choice stored without a mark never counts for the platform.
	bare := AIMaskingPolicy{Connections: map[AIConnectionID]AIRealDataGrant{AIConnectionPlatform: {}}}
	if got := bare.RealData(AIConnection{ID: AIConnectionPlatform}); got.Allowed {
		t.Errorf("empty mark: %+v", got)
	}
	// The mark never reaches an organization on its own provider.
	s.Mode, s.Provider, s.BaseURL = AIModeBYOK, own.Provider, own.BaseURL
	if c := s.Connection(); c != own {
		t.Errorf("own provider: %+v", c)
	}
}
