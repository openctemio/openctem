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
	mark     string
	spec     Spec
	parallel int
	err      error
}

func (s *internalSource) PlatformConnection(context.Context) (Connection, bool) {
	return Connection{Spec: s.spec, Parallel: s.parallel}, true
}
func (s *internalSource) InternalPlatform(_ context.Context, mark string) (Spec, error) {
	if s.err != nil {
		return Spec{}, s.err
	}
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
	p := &internalModelProvider{Provider: inner, source: src, mark: "m1", spec: Spec{BaseURL: internalModelURL}}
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

// The mark opens no second way to the model: with and without it the calls
// count on the same places.
func TestInternalModel_SharesThePlacesOfThePlatform(t *testing.T) {
	src := &internalSource{mark: "m1", parallel: 1, spec: Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: internalModelURL, AllowPrivate: true}}
	f := NewFactory(config.AITriageConfig{TimeoutSeconds: 1})
	f.SetPlatformSource(src)
	f.SetPlaces(NewMemoryPlaces())
	now := time.Now()
	marked := tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now, Internal: tenant.AIInternalModel{Mark: "m1"}}
	unmarked := tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now}
	reserve := func(set tenant.AISettings, org string) (func(), error) {
		t.Helper()
		p, err := f.CreateProviderForTenant(org, set)
		if err != nil {
			t.Fatal(err)
		}
		_, leave, err := Reserve(Background(context.Background(), 0), p)
		return leave, err
	}
	leave, err := reserve(marked, "t1")
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]tenant.AISettings{"marked": marked, "not marked": unmarked} {
		var wait *WaitError
		if _, err := reserve(set, "t2"); !errors.As(err, &wait) {
			t.Errorf("%s: %v, want to wait for the only place", name, err)
		}
	}
	leave()
	if leave, err = reserve(unmarked, "t2"); err != nil {
		t.Fatalf("the place did not come back: %v", err)
	}
	leave()
}

// outcomes notes what the store is told about the provider.
type outcomes struct {
	PlaceStore
	up, down int
}

func (o *outcomes) Up(context.Context, string, string, time.Duration) error { o.up++; return nil }
func (o *outcomes) Down(context.Context, string, time.Duration, time.Duration) (time.Duration, error) {
	o.down++
	return HoldMin, nil
}

// A call that was stopped here is neither an answer, which would end a hold,
// nor an outage, which would start one.
func TestInternalModel_ACallNotSentSaysNothingAboutTheModel(t *testing.T) {
	unread := errors.New("settings not readable")
	for name, tc := range map[string]struct {
		src      *internalSource
		want     error
		up, sent int
	}{
		"mark in force":   {&internalSource{mark: "m1", spec: Spec{BaseURL: internalModelURL}}, nil, 1, 1},
		"mark ended":      {&internalSource{mark: "m2"}, ErrConnectionChanged, 0, 0},
		"another address": {&internalSource{mark: "m1", spec: Spec{BaseURL: "http://10.0.0.6:11434/v1"}}, ErrConnectionChanged, 0, 0},
		"another model":   {&internalSource{mark: "m1", spec: Spec{BaseURL: internalModelURL, Model: "n"}}, ErrConnectionChanged, 0, 0},
		"not readable":    {&internalSource{err: unread}, unread, 0, 0},
	} {
		inner, store := &countingProvider{}, &outcomes{PlaceStore: NewMemoryPlaces()}
		p := WithPlaces(&internalModelProvider{Provider: inner, source: tc.src, mark: "m1", spec: Spec{BaseURL: internalModelURL}}, store, "platform", 1)
		_, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "x"})
		if !errors.Is(err, tc.want) || store.up != tc.up || store.down != 0 || inner.count() != tc.sent {
			t.Errorf("%s: %v, up %d, down %d, sent %d", name, err, store.up, store.down, inner.count())
		}
	}
}

// An organization's pause holds its calls whichever model they go to, the
// platform's internal one too, and no other organization's.
func TestFactory_APauseHoldsEveryModel(t *testing.T) {
	now := time.Now()
	for name, mark := range map[string]string{"platform": "", "internal": "m1"} {
		t.Run(name, func(t *testing.T) {
			f := NewFactory(config.AITriageConfig{TimeoutSeconds: 1, RateLimitRPM: 60})
			f.SetPlatformSource(&internalSource{mark: "m1", parallel: 2,
				spec: Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: internalModelURL, AllowPrivate: true}})
			f.SetPlaces(NewMemoryPlaces())
			f.SetPause(func(_ context.Context, _, tenantID string) (bool, error) { return tenantID == "paused", nil })
			set := tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now, Internal: tenant.AIInternalModel{Mark: mark}}
			for _, tenantID := range []string{"paused", "other"} {
				p, err := f.CreateProviderForTenant(tenantID, set)
				if err != nil {
					t.Fatal(err)
				}
				inner := &countingProvider{}
				p.(*placedProvider).Provider = inner // no network
				_, err = p.Complete(context.Background(), CompletionRequest{UserPrompt: "x"})
				var wait *WaitError
				if held := errors.As(err, &wait) && wait.Paused; held != (tenantID == "paused") || (inner.count() == 0) != held {
					t.Errorf("%s: %v, %d calls", tenantID, err, inner.count())
				}
			}
		})
	}
}

// The mark was given for the receiver the extra headers choose: they go with
// every request, and when they cannot be read nothing goes.
func TestInternalModel_TheExtraHeadersArrive(t *testing.T) {
	src := &internalSource{mark: "m1", spec: Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: internalModelURL, AllowPrivate: true,
		Headers: map[string]string{"x-route": "inside"}}}
	f := newFactory()
	f.SetPlatformSource(src)
	p, err := f.createInternalProvider("platform", "t1", "m1")
	if err != nil {
		t.Fatal(err)
	}
	inner := p
	for wrapped := true; wrapped; {
		switch w := inner.(type) {
		case *observedProvider:
			inner = w.Provider
		case *placedProvider:
			inner = w.Provider
		case *rateLimitedProvider:
			inner = w.Provider
		case *internalModelProvider:
			inner = w.Provider
		default:
			wrapped = false
		}
	}
	g := answerWith(t, inner, answer{status: 200, body: formats["openai"].ok})
	if _, err := p.Complete(t.Context(), question); err != nil {
		t.Fatal(err)
	}
	if len(g.got) != 1 || g.got[0].Header.Get("x-route") != "inside" {
		t.Fatalf("sent: %+v", g.got)
	}
	src.err = errors.New("the extra headers do not decrypt")
	if _, err := p.Complete(t.Context(), question); err == nil || len(g.got) != 1 {
		t.Errorf("sent without them: %v, %d sent", err, len(g.got))
	}
	if _, err := f.createInternalProvider("platform", "t1", "m1"); err == nil {
		t.Error("a provider is built without them")
	}
}
