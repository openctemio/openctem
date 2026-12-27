package llm

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const (
	headerSecret = "pk-fake-9876543210"
	keySecret    = "sk-fake-0123456789"
)

// A gateway's own key beside the key of the provider behind it, in every format.
func TestExtraHeaders_TwoKeys(t *testing.T) {
	for format, f := range formats {
		p, g := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m-1", BaseURL: gatewayURL, APIKey: keySecret, SignIn: SignInBearer,
			Headers: map[string]string{"X-Portkey-Api-Key": headerSecret, "x-route": "fast"}},
			answer{status: 503}, answer{status: 200, body: f.ok})
		if _, err := p.Complete(t.Context(), question); err != nil {
			t.Fatal(format, err)
		}
		if len(g.got) != 2 {
			t.Fatalf("%s: %d sent", format, len(g.got))
		}
		for _, r := range g.got {
			if r.Header.Get("Authorization") != "Bearer "+keySecret || r.Header.Get("x-portkey-api-key") != headerSecret || r.Header.Get("x-route") != "fast" {
				t.Errorf("%s: %v", format, r.Header)
			}
		}
		if strings.Contains(fmt.Sprint(p.Name(), p.Model(), p.Validate()), headerSecret) {
			t.Error("the value is shown")
		}
	}
}

func TestExtraHeaders_Refused(t *testing.T) {
	many := map[string]string{}
	for i := range MaxExtraHeaders + 1 {
		many[fmt.Sprintf("x-h%d", i)] = "v"
	}
	cases := map[string]map[string]string{
		"too many": many, "no value": {"x-a": ""}, "line break": {"x-a": headerSecret + "\r\nHost: x"}, "newline": {"x-a": headerSecret + "\n"},
		"not ascii": {"x-a": headerSecret + "é"}, "too long": {"x-a": strings.Repeat("a", 2049)}, "control": {"x-a": "a\x00b"},
		"twice": {"X-A": "1", "x-a": "2"}, "no name": {"": "v"}, "bad name": {"x a": "v"},
	}
	for _, name := range []string{"Host", "Content-Length", "Content-Type", "Transfer-Encoding", "TE", "Trailer", "Upgrade", "Expect", "Connection",
		"Keep-Alive", "Cookie", "Authorization", "Proxy-Authorization", "X-Forwarded-For", "Forwarded", "Via", "X-Real-IP", "Accept-Encoding",
		"anthropic-version", "Metadata-Flavor", "X-aws-ec2-metadata-token", "bearer", "none"} {
		for _, n := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
			cases[n] = map[string]string{n: headerSecret}
		}
	}
	for name, h := range cases {
		_, err := ValidateHeaders(ProviderOpenAICompatible, SignInDefault, h)
		if !errors.Is(err, ErrInvalidProvider) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "pk-fake") {
			t.Errorf("%s: the refusal repeats the value: %v", name, err)
		}
		if _, err := newFactory().BuildPlatformProvider(Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL, Headers: h}); err == nil {
			t.Errorf("%s: a stored header is not checked again", name)
		}
	}
	// The place of the key is taken, also when it is the usual one of the format.
	for _, c := range []struct{ provider, signIn, name string }{
		{ProviderOpenAICompatible, "api-key", "API-Key"},
		{ProviderAnthropicCompatible, SignInDefault, "x-api-key"},
		{ProviderGeminiCompatible, SignInDefault, "X-Goog-Api-Key"},
	} {
		if _, err := ValidateHeaders(c.provider, c.signIn, map[string]string{c.name: "v"}); err == nil {
			t.Errorf("%+v is taken twice", c)
		}
	}
	got, err := ValidateHeaders(ProviderAnthropicCompatible, SignInBearer, map[string]string{" X-Api-Key ": " a b "})
	if err != nil || got["x-api-key"] != "a b" || len(got) != 1 {
		t.Errorf("%v %v", got, err)
	}
}

// With some gateways a header chooses who answers: what one took says nothing
// about another.
func TestExtraHeaders_WhatWasLearnedIsPerReceiver(t *testing.T) {
	f := newFactory()
	ok := answer{status: 200, body: formats["openai"].ok}
	at := func(route string) Spec {
		return Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL, Headers: map[string]string{"x-route": route}}
	}
	p, _ := connect(t, f, at("a"), answer{status: 400, body: `{"error":{"param":"response_format"}}`}, ok)
	if _, err := p.Complete(t.Context(), question); err != nil {
		t.Fatal(err)
	}
	same, g := connect(t, f, at("a"), ok)
	if _, err := same.Complete(t.Context(), question); err != nil || g.body[0]["response_format"] != nil {
		t.Errorf("learned nothing: %v", err)
	}
	other, g := connect(t, f, at("b"), ok)
	if _, err := other.Complete(t.Context(), question); err != nil || g.body[0]["response_format"] == nil {
		t.Errorf("another receiver pays for it: %v", err)
	}
}

// An organization's stored headers reach its gateway; ones that do not read stop
// the call.
func TestExtraHeaders_OfAnOrganization(t *testing.T) {
	enc, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f := NewFactoryWithEncryption(newFactory().platformConfig, enc)
	sealed, err := enc.EncryptString(`{"x-portkey-api-key":"` + headerSecret + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	s := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, ModelOverride: "m",
		BaseURL: "https://93.184.216.34/v1", HeadersEnc: sealed, HeaderNames: []string{"x-portkey-api-key"}}
	if _, err := f.CreateProviderForTenant("t", s); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{"another key": "AAAA", "names without values": ""} {
		s.HeadersEnc = bad
		if _, err := f.CreateProviderForTenant("t", s); !errors.Is(err, ErrProviderNotConfigured) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
