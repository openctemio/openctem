package llm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Whatever goes wrong with a connection has its own name, in every format, and
// nothing the other side wrote is in it.
func TestProblem_EveryCaseHasItsOwnName(t *testing.T) {
	dial := func(cause error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: cause} }
	refused := dial(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	noName := &net.DNSError{Err: "no such host", Name: "gw.example.com", IsNotFound: true}
	said := `{"error":{"message":"` + secretText + `"}}`
	for name, tc := range map[string]struct {
		a    answer
		want string
	}{
		"key refused":           {answer{status: 401, body: said}, ProblemAuthFailed},
		"no permission":         {answer{status: 403, body: said}, ProblemAccessDenied},
		"no credit":             {answer{status: 402, body: said}, ProblemQuota},
		"model not found":       {answer{status: 404, body: `{"error":{"code":"model_not_found","message":"` + secretText + `"}}`}, ProblemModelNotAvailable},
		"address wrong":         {answer{status: 404, body: said}, ProblemWrongAddress},
		"redirect":              {answer{status: 302, header: map[string]string{"Location": "https://other.example.com"}}, ProblemWrongAddress},
		"a web page":            {answer{status: 200, body: "<html>" + secretText}, ProblemNotAnAIAnswer},
		"unknown form":          {answer{status: 200, body: `{"text":"` + secretText + `"}`}, ProblemInvalidAnswer},
		"half an answer":        {answer{status: 200, body: `{"text":"` + secretText}, ProblemInvalidAnswer},
		"request not taken":     {answer{status: 400, body: said}, ProblemNotSupported},
		"too many requests":     {answer{status: 429, body: said}, ProblemRateLimited},
		"away":                  {answer{status: 503, body: said}, ProblemNotWorking},
		"no answer in time":     {answer{status: 504, body: said}, ProblemTimeout},
		"no connection in time": {answer{err: dial(os.ErrDeadlineExceeded), unsent: true}, ProblemNoConnection},
		"asked, no answer":      {answer{err: dial(os.ErrDeadlineExceeded)}, ProblemTimeout},
		"name not found":        {answer{err: dial(noName), unsent: true}, ProblemNameNotFound},
		"name, by the guard":    {answer{err: fmt.Errorf("ssrf guard: %w", httpsec.ErrUnresolvable), unsent: true}, ProblemNameNotFound},
		"address not allowed":   {answer{err: fmt.Errorf("ssrf guard: %w", httpsec.ErrBlockedDestination), unsent: true}, ProblemBlockedAddress},
		"connection refused":    {answer{err: refused, unsent: true}, ProblemConnectionRefused},
		"no way there":          {answer{err: dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), unsent: true}, ProblemUnreachable},
		"certificate":           {answer{err: &tls.CertificateVerificationError{Err: errors.New("unknown authority")}, unsent: true}, ProblemCertificate},
		"proxy says no":         {answer{err: &httpsec.ProxyRefusedError{Status: 502}, unsent: true}, ProblemProxy},
		"proxy refuses":         {answer{err: &httpsec.ProxyUnreachableError{Err: refused}, unsent: true}, ProblemProxy},
		"name of the proxy":     {answer{err: &httpsec.ProxyUnreachableError{Err: noName}, unsent: true}, ProblemProxy},
		"name behind the proxy": {answer{err: fmt.Errorf("ssrf guard: %w", &httpsec.ProxyLookupError{Host: "gw.example.com"}), unsent: true}, ProblemNameNotFound},
	} {
		for format, f := range formats {
			t.Run(format+" "+name, func(t *testing.T) {
				p, _ := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m", BaseURL: gatewayURL}, tc.a)
				_, err := p.Complete(t.Context(), question)
				if got := Problem(err, f.kind, gatewayURL); got != tc.want {
					t.Errorf("%q, want %q (%v)", got, tc.want, err)
				}
			})
		}
	}
	if Problem(nil, ProviderOpenAICompatible, gatewayURL) != "" || Problem(errors.New(secretText), "claude", "") != ProblemOther {
		t.Error("no error has no problem, and an unknown one has the general name")
	}
}

// OpenAI's formats have /v1 in the base URL; forgetting it is the usual mistake.
func TestProblem_MissingVersion(t *testing.T) {
	for _, tc := range []struct {
		provider, base string
		err            error
		want           string
	}{
		{ProviderOpenAICompatible, "https://gw.example.com", ErrWrongAddress, ProblemMissingV1},
		{ProviderOpenAICompatible, "https://gw.example.com/", ErrNotAnAIAnswer, ProblemMissingV1},
		{ProviderOpenAICompatible, "https://gw.example.com/team/llm", ErrWrongAddress, ProblemMissingV1},
		{ProviderOpenAICompatible, "https://gw.example.com/chat/completions", ErrWrongAddress, ProblemMissingV1},
		{ProviderOpenAIResponses, "https://gw.example.com", ErrWrongAddress, ProblemMissingV1},
		{ProviderOpenAICompatible, "https://gw.example.com/v1", ErrWrongAddress, ProblemWrongAddress},
		{ProviderOpenAICompatible, "https://gw.example.com/api/v3/chat/completions", ErrWrongAddress, ProblemWrongAddress},
		{ProviderOpenAICompatible, "https://gw.example.com/v1beta/openai", ErrNotAnAIAnswer, ProblemNotAnAIAnswer},
		// DeepSeek has none, so nothing is missing there.
		{ProviderOpenAICompatible, "https://api.deepseek.com", ErrWrongAddress, ProblemWrongAddress},
		{ProviderOpenAICompatible, "https://API.deepseek.com/", ErrNotAnAIAnswer, ProblemNotAnAIAnswer},
		{ProviderOpenAICompatible, "https://api.deepseek.com.example.com", ErrWrongAddress, ProblemMissingV1},
		// These add the version themselves.
		{ProviderAnthropicCompatible, "https://gw.example.com", ErrWrongAddress, ProblemWrongAddress},
		{ProviderGeminiCompatible, "https://gw.example.com", ErrWrongAddress, ProblemWrongAddress},
		// The address is not entered by anybody.
		{string(ProviderTypeOpenAI), "", ErrWrongAddress, ProblemWrongAddress},
		// Another problem says nothing about the address.
		{ProviderOpenAICompatible, "https://gw.example.com", ErrAuthFailed, ProblemAuthFailed},
	} {
		if got := Problem(fmt.Errorf("x: %w", tc.err), tc.provider, tc.base); got != tc.want {
			t.Errorf("%s %s %v: %q, want %q", tc.provider, tc.base, tc.err, got, tc.want)
		}
	}
}

// The same with real connections: what the operating system and the TLS client say.
func TestProblem_RealConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ask := func(address string) error {
		client := &http.Client{Transport: &http.Transport{}}
		_, err := caller{client: client, name: "x", own: true}.post(ctx, address, http.Header{}, []byte(`{}`))
		return err
	}

	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	_ = l.Close()
	err = ask(closed)
	if got := Problem(err, ProviderOpenAICompatible, gatewayURL); got != ProblemConnectionRefused {
		t.Errorf("a closed port: %q (%v)", got, err)
	}
	// A run waits and tries again, as before.
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("a closed port is no longer a provider that is away: %v", err)
	}

	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	if got := Problem(ask(srv.URL), ProviderOpenAICompatible, gatewayURL); got != ProblemCertificate {
		t.Errorf("a certificate nobody trusts: %q", got)
	}
}

// A name is a code, never a sentence of somebody else.
func TestProblem_NamesArePlain(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Problems {
		if seen[p] || p == "" || strings.Trim(p, "abcdefghijklmnopqrstuvwxyz_0123456789") != "" {
			t.Errorf("%q", p)
		}
		seen[p] = true
	}
}

// A typed address goes into an audit row only when nothing in it can be a secret.
func TestShownAddress(t *testing.T) {
	for raw, want := range map[string]string{
		" https://gw.example.com/v1 ": "https://gw.example.com/v1", "https://me:pass@gw.example.com/v1": "",
		"https://gw.example.com/v1?key=x": "", "https://gw.example.com/#x": "", "sk-fake-0123456789": "", "": "",
	} {
		if got := ShownAddress(raw); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
}
