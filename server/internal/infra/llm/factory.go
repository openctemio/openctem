package llm

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Factory creates LLM providers based on configuration.
type Factory struct {
	platformConfig config.AITriageConfig
	encryptor      crypto.Encryptor

	// limiters enforce AI_RATE_LIMIT_RPM. One limiter per budget scope,
	// shared process-wide, so the cap holds across concurrent triage jobs
	// rather than per-call. See ratelimit.go.
	limiters *limiterRegistry

	// platformSource is the console's platform AI provider, used when no
	// environment key is set (platformai.Service).
	platformSource PlatformSource

	// places bounds the calls a connection gets at the same time (places.go).
	places PlaceStore
	// paused: see SetPause.
	paused func(ctx context.Context, conn, tenantID string) (bool, error)
	// outcome: see SetOutcome.
	outcome func(ctx context.Context, o Outcome)

	// shapes is what servers turned out not to take (own_address.go).
	shapes shapeMemory
}

// PlatformSource answers the console's platform AI configuration.
type PlatformSource interface {
	// PlatformConnection returns the connection when platform AI is on.
	PlatformConnection(ctx context.Context) (Connection, bool)
}

// Connection is the platform's connection with its limits (0: the defaults).
type Connection struct {
	Spec
	// Parallel is how many calls it gets at the same time.
	Parallel int
	// PerMinute is how many calls a minute it gets from each API process,
	// TenantPerMinute the share of one organization in that.
	PerMinute, TenantPerMinute int
}

// InternalSource answers for the platform's model marked as internal. A
// PlatformSource that can mark its model implements it.
type InternalSource interface {
	// InternalPlatform is the configuration the mark was set for, read fresh,
	// or ErrConnectionChanged when that mark is not in force.
	InternalPlatform(ctx context.Context, mark string) (Spec, error)
}

// Spec is a provider configuration: the platform's (environment or console)
// or an organization's own.
type Spec struct {
	Provider string
	Model    string
	APIKey   string
	// BaseURL is for the kinds with an address of one's own (OwnAddress).
	BaseURL string
	// SignIn is how those kinds sign in: SignInDefault, SignInBearer, SignInNone
	// or the name of the header that holds the key.
	SignIn string
	// Headers are sent with every request to those kinds, beside the key
	// (ValidateHeaders). SECURITY: their values are secrets.
	Headers map[string]string
	// AnswerTime is how long an answer may take (0: the default).
	AnswerTime time.Duration
	// Roots are the certificate authorities trusted for this connection only,
	// the platform's or an organization's at an own address (nil: the system's).
	Roots *x509.CertPool
	// AllowPrivate is honored only for the platform's provider (a console
	// toggle); an organization's URL is always public-only.
	AllowPrivate bool
	// FindFormat lets a connection test try the other formats (Check). SECURITY: only
	// when no stored key or header is in here; those are for the kind they were
	// entered for.
	FindFormat bool
	// ModelsOnly lets a connection test (Check) read the names of the models and ask
	// no question.
	ModelsOnly bool
}

// SetPlatformSource wires the console's platform AI configuration.
func (f *Factory) SetPlatformSource(src PlatformSource) { f.platformSource = src }

// NewFactory creates a new LLM provider factory.
func NewFactory(cfg config.AITriageConfig) *Factory {
	return &Factory{
		platformConfig: cfg,
		encryptor:      crypto.OrRefuse(nil), // organizations' keys need NewFactoryWithEncryption
		limiters:       newLimiterRegistry(),
	}
}

// NewFactoryWithEncryption creates a new LLM provider factory with encryption support.
// SECURITY: organizations' keys are stored encrypted and must decrypt with it.
func NewFactoryWithEncryption(cfg config.AITriageConfig, encryptor crypto.Encryptor) *Factory {
	return &Factory{
		platformConfig: cfg,
		encryptor:      crypto.OrRefuse(encryptor),
		limiters:       newLimiterRegistry(),
	}
}

// rateLimited wraps p with the shared limiter for the given budget scope.
// AI_RATE_LIMIT_RPM <= 0 disables the cap and returns p unchanged.
//
// chosen is the number of the connection itself; it goes before the environment. The
// default does not hold back the queue at a server of one's own (queueFree).
//
// Without this, AI_RATE_LIMIT_RPM was parsed and never read: an operator could
// set it to bound LLM spend and nothing enforced it.
func (f *Factory) rateLimited(p Provider, err error, scope string, chosen int, provider string) (Provider, error) {
	if err != nil || p == nil {
		return p, err
	}
	rpm := cmp.Or(max(chosen, 0), f.platformConfig.RateLimitRPM)
	if rpm <= 0 {
		return p, nil
	}
	if f.limiters == nil {
		// Factory built as a zero value (tests); still enforce, just unshared.
		f.limiters = newLimiterRegistry()
	}
	return queueFree(newRateLimitedProvider(p, f.limiters.get(scope, rpm), rpm, DefaultRateLimitMaxWait),
		OwnAddress(provider) && chosen <= 0 && !f.platformConfig.RateLimitSet), nil
}

// queueFree marks a limit that does not hold back the queue.
func queueFree(p Provider, free bool) Provider {
	if l, ok := p.(*rateLimitedProvider); ok {
		l.queueFree = free
	}
	return p
}

// decryptAPIKey decrypts an organization's stored key (the ciphertext in
// tenant_ai_settings.key_enc). SECURITY: with encryption required, a value that
// does not decrypt is refused; there is no plaintext fallback.
func (f *Factory) decryptAPIKey(key string) (string, error) {
	if key == "" {
		return "", nil
	}
	plaintext, err := f.encryptor.DecryptString(strings.TrimPrefix(key, "enc:v1:"))
	if err != nil {
		return "", fmt.Errorf("failed to decrypt API key: %w", err)
	}
	return plaintext, nil
}

// openHeaders decrypts the extra headers of an organization's connection.
// SECURITY: without them the request could reach another receiver behind the same
// address, so headers that do not read stop the call.
func (f *Factory) openHeaders(s tenant.AISettings) (map[string]string, error) {
	if !s.Provider.OwnAddress() || (s.HeadersEnc == "" && len(s.HeaderNames) == 0) {
		return nil, nil
	}
	plain, err := f.encryptor.DecryptString(s.HeadersEnc)
	if err != nil {
		return nil, fmt.Errorf("%w: the extra headers do not decrypt", ErrProviderNotConfigured)
	}
	return ParseHeaders(plain)
}

// CreateProvider creates an LLM provider based on tenant settings.
// If tenant uses platform AI, uses platform config.
// If tenant uses BYOK, uses tenant's API key.
//
// BYOK providers built this way share one rate-limit budget. Prefer
// CreateProviderForTenant, which gives each BYOK tenant its own.
func (f *Factory) CreateProvider(aiSettings tenant.AISettings) (Provider, error) {
	return f.CreateProviderForTenant("", aiSettings)
}

// CreateProviderForTenant is CreateProvider with the caller's tenant identity,
// which scopes the AI_RATE_LIMIT_RPM budget: platform-mode tenants share the
// platform key's allowance because they share its bill, while each BYOK tenant
// gets its own.
func (f *Factory) CreateProviderForTenant(tenantID string, aiSettings tenant.AISettings) (Provider, error) {
	scope := budgetScope(aiSettings.Mode, tenantID)

	switch aiSettings.Mode {
	case tenant.AIModeDisabled:
		return nil, fmt.Errorf("%w: AI is disabled for this tenant", ErrProviderNotConfigured)

	case tenant.AIModePlatform:
		if mark := aiSettings.Internal.Mark; mark != "" {
			return f.createInternalProvider(scope, tenantID, mark)
		}
		return f.createPlatformProvider(scope, tenantID)

	case tenant.AIModeBYOK:
		return f.createBYOKProvider(aiSettings, scope, tenantID)

	default:
		// Default to platform if mode is empty
		if aiSettings.Mode == "" {
			return f.createPlatformProvider(scope, tenantID)
		}
		return nil, fmt.Errorf("%w: unknown AI mode: %s", ErrInvalidProvider, aiSettings.Mode)
	}
}

// createPlatformProvider creates a provider using platform configuration:
// the environment keys when set, otherwise the console's platform AI setting
// when it is on. The organization's own bucket sits in front of the
// platform key's shared one.
func (f *Factory) createPlatformProvider(scope, tenantID string) (Provider, error) {
	if !f.platformConfig.IsConfigured() && f.platformSource != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, ok := f.platformSource.PlatformConnection(ctx)
		if !ok {
			return nil, fmt.Errorf("%w: platform AI is not turned on", ErrProviderNotConfigured)
		}
		p, err := f.BuildPlatformProvider(c.Spec)
		p, err = f.observed(p, err, platformBudgetScope, "")
		p, err = f.tenantShare(f.rateLimited(p, err, scope, c.PerMinute, c.Provider))(tenantID, c)
		return f.placed(p, err, scope, tenantID, placesArg(c.Parallel, c.Provider))
	}
	var key, envName string
	switch f.platformConfig.PlatformProvider {
	case "claude", "":
		key, envName = f.platformConfig.AnthropicAPIKey, "ANTHROPIC_API_KEY"
	case "openai":
		key, envName = f.platformConfig.OpenAIAPIKey, "OPENAI_API_KEY"
	case "gemini":
		key, envName = f.platformConfig.GeminiAPIKey, "GEMINI_API_KEY"
	default:
		return nil, fmt.Errorf("%w: unknown platform provider: %s", ErrInvalidProvider, f.platformConfig.PlatformProvider)
	}
	if key == "" {
		return nil, fmt.Errorf("%w: %s not configured", ErrProviderNotConfigured, envName)
	}
	p, err := f.BuildPlatformProvider(Spec{Provider: f.platformConfig.PlatformProvider, Model: f.platformConfig.PlatformModel, APIKey: key})
	p, err = f.observed(p, err, platformBudgetScope, "")
	p, err = f.tenantShare(f.rateLimited(p, err, scope, 0, f.platformConfig.PlatformProvider))(tenantID, Connection{})
	return f.placed(p, err, scope, tenantID, placesArg(f.platformConfig.PlatformMaxParallel, f.platformConfig.PlatformProvider))
}

// createInternalProvider is the platform's provider for a request that may
// hold real data, because the organization's settings were read while the mark
// was in force. Address and mark come from one fresh read.
func (f *Factory) createInternalProvider(scope, tenantID, mark string) (Provider, error) {
	src, ok := f.platformSource.(InternalSource)
	if !ok || f.platformConfig.IsConfigured() {
		return nil, ErrConnectionChanged
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	spec, err := src.InternalPlatform(ctx, mark)
	if err != nil {
		return nil, err
	}
	p, err := f.BuildPlatformProvider(spec)
	if err == nil {
		// Inside the limiters: a call that waited is checked when it leaves.
		p = &internalModelProvider{Provider: p, source: src, mark: mark, spec: spec}
	}
	c, _ := f.platformSource.PlatformConnection(ctx)
	p, err = f.observed(p, err, platformInternalConnection, "")
	p, err = f.tenantShare(f.rateLimited(p, err, scope, c.PerMinute, spec.Provider))(tenantID, c)
	// The same connection as the platform's provider without a mark: one count.
	return f.placed(p, err, scope, tenantID, placesArg(c.Parallel, spec.Provider))
}

// internalModelProvider asks before every call whether the mark is still in
// force for the address it calls.
type internalModelProvider struct {
	Provider
	source InternalSource
	mark   string
	spec   Spec
}

// Complete implements Provider.
func (p *internalModelProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	spec, err := p.source.InternalPlatform(ctx, p.mark)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotSent, err)
	}
	if spec.BaseURL != p.spec.BaseURL || spec.Provider != p.spec.Provider || spec.Model != p.spec.Model || spec.SignIn != p.spec.SignIn {
		return nil, ErrConnectionChanged
	}
	return p.Provider.Complete(ctx, req)
}

// tenantShare puts the organization's share of the platform allowance
// (AI_RATE_LIMIT_TENANT_RPM) in front of a platform provider. A call waits
// for its organization's bucket first, then for the shared one, so one
// organization cannot use up the whole platform allowance.
func (f *Factory) tenantShare(p Provider, err error) func(tenantID string, c Connection) (Provider, error) {
	return func(tenantID string, c Connection) (Provider, error) {
		rpm := f.tenantRPM(c)
		if err != nil || p == nil || rpm <= 0 || tenantID == "" {
			return p, err
		}
		if f.limiters == nil {
			f.limiters = newLimiterRegistry()
		}
		return queueFree(newRateLimitedProvider(p, f.limiters.get(platformTenantScopePrefix+tenantID, rpm), rpm, DefaultRateLimitMaxWait),
			OwnAddress(c.Provider) && c.TenantPerMinute <= 0 && !f.platformConfig.RateLimitTenantSet), nil
	}
}

// tenantRPM is an organization's share of the platform's minute: the number of
// the connection, or the environment's, never more than the whole.
func (f *Factory) tenantRPM(c Connection) int {
	share, all := cmp.Or(c.TenantPerMinute, f.platformConfig.TenantShareRPM()), cmp.Or(c.PerMinute, f.platformConfig.RateLimitRPM)
	if share > 0 && all > 0 {
		return min(share, all)
	}
	return max(share, 0)
}

// Limits are how fast an organization's connection may be asked, and by whose
// choice. Whoever may see them may see the address no more than before.
type Limits struct {
	// PerMinute is calls a minute from this API process (0: no limit) outside the
	// queue, Places calls at the same time over all of them.
	PerMinute, Places int
	// PlacesChosen and MinuteChosen: an administrator chose the number for this
	// connection. Without, Places is where it starts to find its number, up to
	// MaxFoundPlaces.
	PlacesChosen, MinuteChosen bool
	// QueueFree: PerMinute does not hold back the queue.
	QueueFree bool
	// OwnServer: an address an administrator entered, not a hosted provider.
	OwnServer bool
	// Platform: the platform's administrator changes them, not the organization's.
	Platform bool
}

// Limits reads them for planning and for a forecast; the limits hold by themselves.
func (f *Factory) Limits(ctx context.Context, s tenant.AISettings) Limits {
	all := max(f.platformConfig.RateLimitRPM, 0)
	if s.Mode == tenant.AIModeBYOK {
		return Limits{PerMinute: cmp.Or(s.PerMinute, all), Places: PlacesFor(s.MaxParallel, string(s.Provider)),
			PlacesChosen: s.MaxParallel > 0, MinuteChosen: s.PerMinute > 0, OwnServer: OwnAddress(string(s.Provider)),
			QueueFree: OwnAddress(string(s.Provider)) && s.PerMinute <= 0 && !f.platformConfig.RateLimitSet}
	}
	if f.platformConfig.IsConfigured() || f.platformSource == nil {
		return Limits{PerMinute: cmp.Or(f.tenantRPM(Connection{}), all), Places: PlacesFor(f.platformConfig.PlatformMaxParallel, f.platformConfig.PlatformProvider),
			PlacesChosen: f.platformConfig.PlatformMaxParallel > 0, OwnServer: OwnAddress(f.platformConfig.PlatformProvider), Platform: true}
	}
	c, _ := f.platformSource.PlatformConnection(ctx)
	l := Limits{PerMinute: cmp.Or(f.tenantRPM(c), c.PerMinute, all), Places: PlacesFor(c.Parallel, c.Provider),
		PlacesChosen: c.Parallel > 0, OwnServer: OwnAddress(c.Provider), Platform: true}
	// The smaller of the two numbers counts.
	l.QueueFree = l.OwnServer && c.PerMinute <= 0 && c.TenantPerMinute <= 0 && !f.platformConfig.RateLimitSet && !f.platformConfig.RateLimitTenantSet
	l.MinuteChosen = l.PerMinute > 0 && (l.PerMinute == c.TenantPerMinute || l.PerMinute == c.PerMinute)
	return l
}

// Speed is the two numbers of Limits.
func (f *Factory) Speed(ctx context.Context, s tenant.AISettings) (perMinute, places int) {
	l := f.Limits(ctx, s)
	return l.PerMinute, l.Places
}

// BuildPlatformProvider builds a provider from a configuration (also the
// console's key test), without the rate limit.
func (f *Factory) BuildPlatformProvider(spec Spec) (Provider, error) {
	return f.build(spec)
}

const (
	// maxRetries is how often a provider client asks again at once, after a
	// provider that was away for a moment. Anything longer is the queue's
	// business: a client that keeps asking adds to the load.
	maxRetries = 1
	// ownServerTimeout is the shortest time a server of one's own gets for
	// an answer: a model on one's own hardware is slower than a cloud provider.
	ownServerTimeout = 120 * time.Second
)

// build is the one place a provider is constructed, for the platform's
// configuration and an organization's own alike.
func (f *Factory) build(spec Spec) (Provider, error) {
	timeout, answers := time.Duration(f.platformConfig.TimeoutSeconds)*time.Second, spec.AnswerTime
	if OwnAddress(spec.Provider) {
		timeout = max(timeout, ownServerTimeout)
	}
	if answers > 0 {
		answers = min(max(answers, MinAnswerTime), MaxAnswerTime)
		timeout = answers
	}
	own := OpenAICompatibleConfig{BaseURL: spec.BaseURL, APIKey: spec.APIKey, Model: spec.Model, AllowPrivate: spec.AllowPrivate,
		SignIn: spec.SignIn, Headers: spec.Headers, Roots: spec.Roots, Timeout: timeout, MaxRetries: maxRetries}
	switch spec.Provider {
	case "claude", "":
		p, err := NewClaudeProvider(ClaudeConfig{APIKey: spec.APIKey, Model: spec.Model, Timeout: timeout, MaxRetries: maxRetries})
		if err != nil {
			return nil, err
		}
		p.answers = answers
		return p, nil
	case "openai":
		p, err := NewOpenAIProvider(OpenAIConfig{APIKey: spec.APIKey, Model: spec.Model, Timeout: timeout, MaxRetries: maxRetries})
		if err != nil {
			return nil, err
		}
		p.answers, p.shapes = answers, &f.shapes
		return p, nil
	case "gemini":
		p, err := NewGeminiProvider(GeminiConfig{APIKey: spec.APIKey, Model: spec.Model, Timeout: timeout, MaxRetries: maxRetries})
		if err != nil {
			return nil, err
		}
		p.answers, p.shapes = answers, &f.shapes
		return p, nil
	case ProviderOpenAICompatible:
		p, err := NewOpenAICompatibleProvider(own)
		if err != nil {
			return nil, err
		}
		p.answers, p.shapes = answers, &f.shapes
		return p, nil
	case ProviderAnthropicCompatible:
		p, err := NewAnthropicCompatibleProvider(own)
		if err != nil {
			return nil, err
		}
		p.answers = answers
		return p, nil
	case ProviderOpenAIResponses:
		p, err := NewResponsesProvider(own)
		if err != nil {
			return nil, err
		}
		p.answers, p.shapes = answers, &f.shapes
		return p, nil
	case ProviderGeminiCompatible:
		p, err := NewGeminiCompatibleProvider(own)
		if err != nil {
			return nil, err
		}
		p.answers, p.shapes = answers, &f.shapes
		return p, nil
	default:
		return nil, fmt.Errorf("%w: unknown provider: %s", ErrInvalidProvider, spec.Provider)
	}
}

// createBYOKProvider creates a provider using tenant's own API key.
func (f *Factory) createBYOKProvider(settings tenant.AISettings, scope, tenantID string) (Provider, error) {
	// A server at an own address may need no key (the settings allow that);
	// every other provider does.
	if settings.APIKey == "" && !settings.Provider.OwnAddress() {
		return nil, fmt.Errorf("%w: tenant API key not configured", ErrProviderNotConfigured)
	}

	// Decrypt API key if encrypted
	apiKey, err := f.decryptAPIKey(settings.APIKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderNotConfigured, err)
	}

	provider := string(settings.Provider)
	if !settings.Provider.IsValid() {
		return nil, fmt.Errorf("%w: unknown provider: %s", ErrInvalidProvider, settings.Provider)
	}
	model := settings.ModelOverride
	if model == "" {
		model = defaultModel(provider)
	}
	// SECURITY: an organization's own endpoint is public-only (AllowPrivate
	// is never set here), so it cannot reach the platform's network. It is
	// vetted again here (a stored URL may predate a rule) and at every dial.
	if OwnAddress(provider) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		switch _, err := ValidateBaseURL(ctx, settings.BaseURL, false); {
		case errors.Is(err, httpsec.ErrUnresolvable):
			// Not a wrong setting: it can resolve again in a minute.
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, httpsec.ErrUnresolvable)
		case err != nil:
			return nil, err
		}
	}
	headers, err := f.openHeaders(settings)
	if err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if OwnAddress(provider) {
		// SECURITY: authorities that do not read stop the call, the system's are not
		// used instead.
		if roots, _, err = ParseAuthorities(settings.CAPEM); err != nil {
			return nil, fmt.Errorf("%w: the certificate authority does not read", ErrProviderNotConfigured)
		}
	}
	p, err := f.build(Spec{Provider: provider, Model: model, APIKey: apiKey, BaseURL: settings.BaseURL,
		SignIn: settings.SignIn, Headers: headers, Roots: roots, AnswerTime: time.Duration(settings.AnswerSeconds) * time.Second})
	if tenantID != "" { // without one there is nobody to tell
		p, err = f.observed(p, err, scope, tenantID)
	}
	p, err = f.rateLimited(p, err, scope, settings.PerMinute, provider)
	return f.placed(p, err, scope, tenantID, placesArg(settings.MaxParallel, provider))
}

func defaultModel(provider string) string {
	switch provider {
	case "claude":
		return defaultClaudeModel
	case "openai":
		return defaultOpenAIModel
	case "gemini":
		return defaultGeminiModel
	}
	return "" // an own address: the organization names the model
}

// IsPlatformEnabled reports whether an environment provider key is set.
func (f *Factory) IsPlatformEnabled() bool {
	return f.platformConfig.IsConfigured()
}
