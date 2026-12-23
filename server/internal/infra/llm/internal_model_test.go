package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// internalSource is a console configuration with a mark that a test moves.
type internalSource struct {
	mark string
	spec Spec
}

func (s *internalSource) PlatformAI(context.Context) (string, string, string, bool) {
	return s.spec.Provider, s.spec.Model, s.spec.APIKey, true
}
func (s *internalSource) PlatformAIEndpoint(context.Context) (string, bool) {
	return s.spec.BaseURL, s.spec.AllowPrivate
}
func (s *internalSource) InternalPlatform(_ context.Context, mark string) (Spec, error) {
	if mark == "" || mark != s.mark {
		return Spec{}, ErrConnectionChanged
	}
	return s.spec, nil
}

const internalModelURL = "http://10.0.0.5:11434/v1"

// docs/specs/ai-internal-platform-model.md, R5, scenario 14: every call of an
// answer asks again, and goes out only to the address the mark is for.
func TestInternalModel_CheckedBeforeEveryCall(t *testing.T) {
	src := &internalSource{mark: "m1", spec: Spec{BaseURL: internalModelURL}}
	inner := &countingProvider{}
	p := &internalModelProvider{Provider: inner, source: src, mark: "m1", baseURL: internalModelURL}
	ask := func() error {
		_, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "web01.example.com"})
		return err
	}
	if err := ask(); err != nil || inner.count() != 1 {
		t.Fatalf("marked: %v, %d calls", err, inner.count())
	}
	src.mark = "m2"
	if err := ask(); !errors.Is(err, ErrConnectionChanged) || inner.count() != 1 {
		t.Errorf("the mark ended: %v, %d calls; want no second call", err, inner.count())
	}
	src.mark, src.spec.BaseURL = "m1", "http://10.0.0.6:11434/v1"
	if err := ask(); !errors.Is(err, ErrConnectionChanged) || inner.count() != 1 {
		t.Errorf("another address: %v, %d calls; want no second call", err, inner.count())
	}
}

// R5, scenario 8: settings read before a change build no provider after it,
// and a provider built before it makes no call.
func TestFactory_InternalModelChangedWhileARequestRuns(t *testing.T) {
	src := &internalSource{mark: "m1", spec: Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: internalModelURL, AllowPrivate: true}}
	f := NewFactory(config.AITriageConfig{TimeoutSeconds: 1, RateLimitRPM: 60})
	f.SetPlatformSource(src)
	now := time.Now()
	set := tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now, Internal: tenant.AIInternalModel{Mark: "m1"}}
	p, err := f.CreateProviderForTenant("t1", set)
	if err != nil {
		t.Fatal(err)
	}
	src.mark = "m2"
	if _, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "x"}); !errors.Is(err, ErrConnectionChanged) {
		t.Errorf("built before the change: %v, want ErrConnectionChanged and no call", err)
	}
	if _, err := f.CreateProviderForTenant("t1", set); !errors.Is(err, ErrConnectionChanged) {
		t.Errorf("built after the change: %v, want ErrConnectionChanged", err)
	}
	// Nothing marked: as before.
	set.Internal = tenant.AIInternalModel{}
	if p, err := f.CreateProviderForTenant("t1", set); err != nil || p.Name() != ProviderOpenAICompatible {
		t.Errorf("not marked: %v", err)
	}
	// A provider key in the environment pins a hosted provider: no mark counts.
	f = NewFactory(config.AITriageConfig{PlatformProvider: "claude", AnthropicAPIKey: "test-key"})
	f.SetPlatformSource(&internalSource{mark: "m1"})
	set.Internal.Mark = "m1"
	if _, err := f.CreateProviderForTenant("t1", set); !errors.Is(err, ErrConnectionChanged) {
		t.Errorf("environment provider with a mark: %v, want a refusal", err)
	}
}

// A server that may get real data answers with a redirect that repeats the
// request, prompt included, at another host (307, 308): it is not followed, for
// the platform's model and for an organization's own alike.
func TestRealDataNeverFollowsARedirect(t *testing.T) {
	const prompt = "web01.example.com"
	f := NewFactory(config.AITriageConfig{TimeoutSeconds: 5})
	for name, spec := range map[string]Spec{
		"platform's internal model": {Provider: ProviderOpenAICompatible, Model: "m", BaseURL: internalModelURL, AllowPrivate: true},
		"organization's own model":  {Provider: ProviderOpenAICompatible, Model: "m", BaseURL: "https://llm.example.com/v1"},
	} {
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(name+" "+strconv.Itoa(status), func(t *testing.T) {
				moved := ""
				other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					moved += r.Method + " " + string(b)
				}))
				defer other.Close()
				asked := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					asked++
					http.Redirect(w, r, other.URL, status)
				}))
				defer srv.Close()

				built, err := f.build(spec)
				if err != nil {
					t.Fatal(err)
				}
				p, ok := built.(*OpenAIProvider)
				if !ok {
					t.Fatalf("provider is %T", built)
				}
				// The rule itself: whatever the target, the redirect is the answer.
				// (The guarded client's own rule would refuse the test server
				// below for its address, which would hide a missing one.)
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://other.example.com/v1", nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := p.httpClient.CheckRedirect(req, []*http.Request{req}); !errors.Is(got, http.ErrUseLastResponse) {
					t.Fatalf("redirect rule = %v, want never to follow", got)
				}
				// And with that rule on a real exchange.
				c := srv.Client()
				c.CheckRedirect = p.httpClient.CheckRedirect
				p.httpClient, p.endpoint = c, srv.URL
				if _, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: prompt}); err == nil {
					t.Error("a redirect counted as an answer")
				}
				if moved != "" || asked != 1 {
					t.Errorf("asked %d times, the other host got %q; want one request and nothing there", asked, moved)
				}
			})
		}
	}
}
