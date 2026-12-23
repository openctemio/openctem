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
	p := grant(own, false)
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
