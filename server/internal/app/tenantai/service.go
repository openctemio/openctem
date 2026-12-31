// Package tenantai is an organization's AI settings: whether AI triage is
// turned on (consent), where the AI comes from (the platform's provider, the
// organization's own provider, or off), the own provider's kind, base URL,
// model and write-only key, and a "test connection" call.
//
// Security model (docs/architecture/ai-triage.md):
//
//   - Reads and writes are scoped to one organization; the API checks the
//     role and a recent sign-in before the service runs.
//   - The key is encrypted with APP_ENCRYPTION_KEY, never returned (only
//     "set", its last four characters and when and by whom it was set) and
//     never audited. A stored key is only ever sent to the endpoint it was
//     entered for: changing the provider, the base URL or the sign-in drops it.
//   - An own provider's base URL is public-only and https-only (the platform
//     toggle for private addresses never applies), vetted at save time and at
//     every connection by the SSRF-safe client.
//   - The platform may forbid own providers; the service refuses to select
//     one and the AI worker refuses to use one, without falling back to the
//     platform key.
//   - Every change is audited as critical, a test as low; neither records
//     the key.
package tenantai

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Sources an organization can choose.
const (
	SourcePlatform = "platform"
	SourceOwn      = "own"
	SourceOff      = "off"
)

// Providers an organization can bring.
var Providers = []string{"claude", "openai", "gemini", llm.ProviderOpenAICompatible, llm.ProviderAnthropicCompatible,
	llm.ProviderOpenAIResponses, llm.ProviderGeminiCompatible}

// Errors of the service.
var (
	ErrInvalid               = fmt.Errorf("%w: invalid AI settings", shared.ErrValidation)
	ErrOwnProviderNotAllowed = aitriage.ErrOwnProviderNotAllowed
	ErrTooManyTests          = errors.New("too many connection tests; wait a moment")
	// ErrTooManySaves: a save looks the address up, so it is limited like a test.
	ErrTooManySaves = errors.New("too many changes of the address; wait a moment")
	// ErrAddressRefused is the one answer for an address the platform does not
	// connect to, whatever the reason.
	ErrAddressRefused = fmt.Errorf("%w: this address cannot be used", ErrInvalid)
	ErrKeyAgain       = fmt.Errorf("%w: enter the key again: it was entered for another address, sign-in or set of extra headers", ErrInvalid)
	// ErrHeadersAgain: like the key, extra headers belong to one destination.
	ErrHeadersAgain = fmt.Errorf("%w: enter the extra headers again: they were entered for another address or sign-in", ErrInvalid)
	// ErrSettingChanged: the setting changed after it was read for this change.
	ErrSettingChanged = fmt.Errorf("%w: the AI setting changed meanwhile", shared.ErrConflict)
	ErrNoActor        = fmt.Errorf("%w: turning AI triage on needs a signed-in administrator", shared.ErrValidation)
)

var keyRE = regexp.MustCompile(`^[\x21-\x7e]{8,512}$`)

func validModel(m string) bool { return llm.ValidModel(m) }

// OrgPolicy is the platform policy on organizations' own providers.
type OrgPolicy interface {
	OrgProviderAllowed(ctx context.Context) bool
}

// ProviderBuilder builds a provider from a configuration (*llm.Factory).
type ProviderBuilder interface {
	BuildPlatformProvider(spec llm.Spec) (llm.Provider, error)
}

// Service reads and changes an organization's AI settings.
type Service struct {
	repo      tenant.AISettingsRepository
	encryptor crypto.Encryptor
	audit     *auditapp.AuditService
	builder   ProviderBuilder
	policy    OrgPolicy
	log       *logger.Logger
	stepUp    shared.RecentAuthGate
	usesAI    func(ctx context.Context, tenantID, person shared.ID) (bool, error)
	notifier  LooseningNotifier
	defaults  func() tenant.AISettings
	// limits refuses a loosening to whoever may only tighten. Nil refuses too.
	limits *ailimitapp.Guard
	// providers builds the provider of an assistant answer (SetTenantProviders).
	providers TenantProviderFactory
	// internal is the platform's mark of its model (SetInternalModel).
	internal InternalModelReader

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	now      func() time.Time
}

// NewService creates the service. policy may be nil (own providers allowed).
func NewService(repo tenant.AISettingsRepository, encryptor crypto.Encryptor, auditSvc *auditapp.AuditService,
	builder ProviderBuilder, policy OrgPolicy, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: repo, encryptor: encryptor, audit: auditSvc, builder: builder, policy: policy,
		log: log.With("service", "tenant_ai"), limiters: map[string]*rate.Limiter{}, now: time.Now}
}

// View is what an administrator sees: never the key.
type View struct {
	Enabled   bool
	EnabledAt *time.Time
	EnabledBy string
	Source    string
	Provider  string
	BaseURL   string
	Model     string
	KeySet    bool
	KeyLast4  string
	// MaxParallel is the chosen number (0: none), Parallel the one that applies.
	MaxParallel, Parallel int
	// SignIn, PerMinute and AnswerSeconds: see tenant.AISettings.
	SignIn                   string
	PerMinute, AnswerSeconds int
	// OwnMonthlyTokens is the organization's stop for its own key, 0 = none.
	OwnMonthlyTokens int64
	// HeaderNames are the names of the extra headers, never their values.
	HeaderNames []string
	// CAPEM are the connection's own certificate authorities, Authorities how they
	// are shown.
	CAPEM       string
	Authorities []llm.Authority
	// KeyUpdatedAt / KeyUpdatedBy: when and by whom the key was set.
	KeyUpdatedAt *time.Time
	KeyUpdatedBy string
	UpdatedAt    *time.Time
	UpdatedBy    string
	// OwnProviderAllowed is the platform policy.
	OwnProviderAllowed bool
	// Ended names the permissions this save turned off, because the connection is
	// another one now: real_data, evidence.
	Ended []string
}

// Update is a partial change: nil fields keep their value. APIKey: nil keeps
// the stored key, "" removes it, any other value replaces it.
type Update struct {
	Enabled  *bool
	Source   *string
	Provider *string
	BaseURL  *string
	Model    *string
	APIKey   *string
	// MaxParallel is how many calls the own provider gets at the same time
	// (0: the default of its kind).
	MaxParallel *int
	// SignIn, PerMinute and AnswerSeconds: see tenant.AISettings.
	SignIn        *string
	PerMinute     *int
	AnswerSeconds *int
	// OwnMonthlyTokens: see tenant.AISettings.
	OwnMonthlyTokens *int64
	// Headers are the extra headers of an own address: nil keeps the stored
	// ones, any other value replaces them all (an empty one removes them).
	Headers *map[string]string
	// CAPEM: see tenant.AISettings.
	CAPEM *string
	// ModelsOnly lets Test read the names of the models and ask no question; Model
	// plays no part. A save does not use it.
	ModelsOnly bool
}

// headers settles the extra headers of next. SECURITY: their values are secrets
// like the key, so stored ones go only where they were entered for; dropped
// reports that they were left out because of that.
func (s *Service) headers(in Update, cur tenant.AISettings, next *tenant.AISettings) (dropped bool, err error) {
	next.HeadersEnc, next.HeaderNames = "", nil
	if !next.Provider.OwnAddress() {
		return false, nil
	}
	if in.Headers == nil {
		if cur.HeadersEnc == "" {
			return false, nil
		}
		if cur.Provider != next.Provider || cur.BaseURL != next.BaseURL || cur.SignIn != next.SignIn || cur.CAPEM != next.CAPEM {
			return true, nil
		}
		next.HeadersEnc, next.HeaderNames = cur.HeadersEnc, cur.HeaderNames
		return false, nil
	}
	h, err := llm.ValidateHeaders(string(next.Provider), next.SignIn, *in.Headers)
	if err != nil {
		return false, fmt.Errorf("%w: %s", ErrInvalid, urlReason(err))
	}
	if len(h) == 0 {
		return false, nil
	}
	next.HeaderNames = llm.HeaderNames(h)
	// The same ones again are no change: their ciphertext stays.
	if old, err := s.openHeaders(cur); err == nil && maps.Equal(old, h) {
		next.HeadersEnc = cur.HeadersEnc
		return false, nil
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return false, fmt.Errorf("encode AI headers: %w", err)
	}
	if next.HeadersEnc, err = s.encryptor.EncryptString(string(raw)); err != nil {
		return false, fmt.Errorf("encrypt AI headers: %w", err)
	}
	return false, nil
}

func (s *Service) openHeaders(a tenant.AISettings) (map[string]string, error) {
	if a.HeadersEnc == "" {
		return nil, nil
	}
	plain, err := s.encryptor.DecryptString(a.HeadersEnc)
	if err != nil {
		return nil, err
	}
	return llm.ParseHeaders(plain)
}

// Limits of a connection's numbers.
const (
	maxPerMinute     = 6000
	minAnswerSeconds = int(llm.MinAnswerTime / time.Second)
	maxAnswerSeconds = int(llm.MaxAnswerTime / time.Second)
)

// connection applies the sign-in and the limits of in to a.
func (in Update) connection(a *tenant.AISettings) error {
	if in.SignIn != nil {
		s, err := llm.ValidateSignIn(*in.SignIn)
		if err != nil {
			return fmt.Errorf("%w: the sign-in: %s", ErrInvalid, urlReason(err))
		}
		a.SignIn = s
	}
	if in.CAPEM != nil {
		if _, _, err := llm.ParseAuthorities(*in.CAPEM); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, urlReason(err))
		}
		a.CAPEM = strings.TrimSpace(*in.CAPEM)
	}
	if !a.Provider.OwnAddress() {
		a.SignIn, a.CAPEM = "", ""
	}
	if in.PerMinute != nil {
		if *in.PerMinute < 0 || *in.PerMinute > maxPerMinute {
			return fmt.Errorf("%w: requests a minute must be from 1 to %d", ErrInvalid, maxPerMinute)
		}
		a.PerMinute = *in.PerMinute
	}
	if n := in.OwnMonthlyTokens; n != nil {
		if *n < 0 || *n > aitriage.MostMonthlyTokens {
			return fmt.Errorf("%w: the monthly stopping point must be from 0 to %d tokens", ErrInvalid, int64(aitriage.MostMonthlyTokens))
		}
		a.OwnMonthlyTokens = *n
	}
	if n := in.AnswerSeconds; n != nil {
		if *n != 0 && (*n < minAnswerSeconds || *n > maxAnswerSeconds) {
			return fmt.Errorf("%w: the time for an answer must be from %d to %d seconds", ErrInvalid, minAnswerSeconds, maxAnswerSeconds)
		}
		a.AnswerSeconds = *n
	}
	return nil
}

// sameDestination reports whether a key entered for a may be used by b.
func sameDestination(a, b tenant.AISettings) bool {
	return a.Provider == b.Provider && a.BaseURL == b.BaseURL && a.SignIn == b.SignIn && a.HeadersEnc == b.HeadersEnc && a.CAPEM == b.CAPEM
}

// stamp is the current time at the precision the database keeps.
func (s *Service) stamp() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

func (s *Service) ownAllowed(ctx context.Context) bool {
	return s.policy == nil || s.policy.OrgProviderAllowed(ctx)
}

func source(m tenant.AIMode) string {
	switch m {
	case tenant.AIModeBYOK:
		return SourceOwn
	case tenant.AIModeDisabled:
		return SourceOff
	default:
		return SourcePlatform
	}
}

func (s *Service) view(ctx context.Context, a tenant.AISettings) View {
	return View{
		Enabled: a.OptedIn(), EnabledAt: a.EnabledAt, EnabledBy: a.EnabledBy,
		Source: source(a.Mode), Provider: string(a.Provider), BaseURL: a.BaseURL, Model: a.ModelOverride,
		KeySet: a.APIKey != "", KeyLast4: a.KeyLast4, KeyUpdatedAt: a.KeyUpdatedAt, KeyUpdatedBy: a.KeyUpdatedBy,
		UpdatedAt: a.UpdatedAt, UpdatedBy: a.UpdatedBy, OwnProviderAllowed: s.ownAllowed(ctx),
		MaxParallel: a.MaxParallel, Parallel: llm.PlacesFor(a.MaxParallel, string(a.Provider)),
		SignIn: a.SignIn, PerMinute: a.PerMinute, AnswerSeconds: a.AnswerSeconds, OwnMonthlyTokens: a.OwnMonthlyTokens, HeaderNames: a.HeaderNames,
		CAPEM: a.CAPEM, Authorities: llm.Authorities(a.CAPEM),
	}
}

// Get returns the organization's AI settings without the key.
func (s *Service) Get(ctx context.Context, tenantID string) (View, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return View{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	a, err := s.repo.Get(ctx, tid, tenant.AISettings{})
	if err != nil {
		return View{}, err
	}
	return s.view(ctx, a), nil
}

// Save applies a change and audits it as critical (never the key).
//
//nolint:cyclop,gocognit // one linear validation of a partial update
func (s *Service) Save(ctx context.Context, tenantID string, in Update, actx auditapp.AuditContext) (View, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return View{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	cur, err := s.repo.Get(ctx, tid, tenant.AISettings{})
	if err != nil {
		return View{}, err
	}
	next := cur
	if next.Mode == "" {
		next.Mode = tenant.AIModePlatform
	}

	if in.Enabled != nil && *in.Enabled != cur.OptedIn() {
		if *in.Enabled && actx.ActorID == "" {
			return View{}, ErrNoActor
		}
		next.SetOptIn(*in.Enabled, actx.ActorID, s.stamp())
	}
	if in.Source != nil {
		switch *in.Source {
		case SourcePlatform:
			next.Mode = tenant.AIModePlatform
		case SourceOwn:
			next.Mode = tenant.AIModeBYOK
		case SourceOff:
			next.Mode = tenant.AIModeDisabled
		default:
			return View{}, fmt.Errorf("%w: the source must be platform, own or off", ErrInvalid)
		}
	}
	if next.Mode == tenant.AIModeBYOK && !s.ownAllowed(ctx) {
		return View{}, ErrOwnProviderNotAllowed
	}
	if in.Provider != nil {
		p := strings.TrimSpace(*in.Provider)
		if p != "" && !tenant.LLMProvider(p).IsValid() {
			return View{}, fmt.Errorf("%w: the provider must be one of %s", ErrInvalid, strings.Join(Providers, ", "))
		}
		next.Provider = tenant.LLMProvider(p)
	}
	if in.BaseURL != nil {
		next.BaseURL = strings.TrimSpace(*in.BaseURL)
	}
	if in.Model != nil {
		m := strings.TrimSpace(*in.Model)
		if m != "" && !validModel(m) {
			return View{}, fmt.Errorf("%w: the model name has an unexpected shape", ErrInvalid)
		}
		next.ModelOverride = m
	}
	if in.MaxParallel != nil {
		if *in.MaxParallel < 0 || *in.MaxParallel > llm.MaxPlaces {
			return View{}, fmt.Errorf("%w: requests at the same time must be from 1 to %d", ErrInvalid, llm.MaxPlaces)
		}
		next.MaxParallel = *in.MaxParallel
	}
	if !next.Provider.OwnAddress() {
		next.BaseURL = ""
	}
	if err := in.connection(&next); err != nil {
		return View{}, err
	}
	if next.BaseURL != "" && next.BaseURL != cur.BaseURL {
		next.BaseURL = strings.TrimRight(next.BaseURL, "/")
	}
	headersDropped, err := s.headers(in, cur, &next)
	if err != nil {
		return View{}, err
	}

	// SECURITY: a stored key is sent only to the endpoint it was entered for.
	keyChanged := false
	if !sameDestination(cur, next) {
		if cur.APIKey != "" && in.APIKey == nil {
			keyChanged = true
		}
		next.APIKey, next.KeyLast4, next.KeyUpdatedAt, next.KeyUpdatedBy = "", "", nil, ""
	}
	if in.APIKey != nil {
		keyChanged = true
		next.APIKey, next.KeyLast4, next.KeyUpdatedAt, next.KeyUpdatedBy = "", "", nil, ""
		if v := strings.TrimSpace(*in.APIKey); v != "" {
			if !keyRE.MatchString(v) {
				return View{}, fmt.Errorf("%w: the API key must be 8-512 printable characters without spaces", ErrInvalid)
			}
			enc, err := s.encryptor.EncryptString(v)
			if err != nil {
				return View{}, fmt.Errorf("encrypt AI key: %w", err)
			}
			now := s.stamp()
			next.APIKey, next.KeyLast4, next.KeyUpdatedAt, next.KeyUpdatedBy = enc, v[len(v)-4:], &now, actx.ActorID
		}
	}

	if next.SignIn == llm.SignInNone {
		next.APIKey, next.KeyLast4, next.KeyUpdatedAt, next.KeyUpdatedBy = "", "", nil, ""
	} else if next.Mode == tenant.AIModeBYOK && keyChanged && in.APIKey == nil {
		// It would go on without a key; the administrator should know why.
		return View{}, ErrKeyAgain
	}
	if next.Mode == tenant.AIModeBYOK && headersDropped {
		return View{}, ErrHeadersAgain
	}

	// An own provider that is selected must be complete and its URL safe.
	if next.Mode == tenant.AIModeBYOK {
		if err := s.checkComplete(ctx, next); err != nil {
			return View{}, err
		}
	}
	if next.BaseURL != "" && (next.BaseURL != cur.BaseURL || (next.Mode == tenant.AIModeBYOK && cur.Mode != tenant.AIModeBYOK)) {
		// A new URL is vetted even while the source is not "own", so a stored
		// URL is never an unsafe one.
		if !s.allow("save", tenantID, actx.ActorID) {
			return View{}, ErrTooManySaves
		}
		norm, err := llm.ValidateBaseURL(ctx, next.BaseURL, false)
		if err != nil {
			if s.addressRefused(err) {
				return View{}, ErrAddressRefused
			}
			return View{}, fmt.Errorf("%w: %s", ErrInvalid, urlReason(err))
		}
		next.BaseURL = norm
	}

	// Saving another source, destination or model ends the permissions to send
	// real data and evidence (the store does it); the audit row says so.
	realDataEnded, evidenceEnded := false, false
	if next.Mode != cur.Mode || !sameDestination(cur, next) || next.ModelOverride != cur.ModelOverride {
		if m, ok := s.repo.(tenant.AIMaskingRepository); ok {
			p, err := m.GetMasking(ctx, tid)
			if err != nil {
				return View{}, err
			}
			realDataEnded, evidenceEnded = len(p.Connections) > 0, len(p.Evidence) > 0
		}
	}

	// So does restricted data, when its requests go somewhere else.
	restrictedEnded := false
	if !sameAIConnection(cur, next) {
		if restrictedEnded, err = s.restrictedInForce(ctx, tid, s.withPlatform(ctx, cur).ConfiguredConnection()); err != nil {
			return View{}, err
		}
	}

	now := s.stamp()
	next.UpdatedAt, next.UpdatedBy = &now, actx.ActorID
	if err := s.repo.Save(ctx, tid, next, cur.UpdatedAt); err != nil {
		return View{}, err
	}

	if changed := cur.OptedIn() != next.OptedIn() || cur.Mode != next.Mode || cur.Provider != next.Provider ||
		cur.BaseURL != next.BaseURL || cur.ModelOverride != next.ModelOverride || cur.MaxParallel != next.MaxParallel ||
		cur.SignIn != next.SignIn || cur.PerMinute != next.PerMinute || cur.AnswerSeconds != next.AnswerSeconds ||
		cur.OwnMonthlyTokens != next.OwnMonthlyTokens ||
		cur.HeadersEnc != next.HeadersEnc || cur.CAPEM != next.CAPEM || keyChanged; changed {
		actx.TenantID = tenantID
		event := auditapp.NewSuccessEvent(audit.ActionAISettingsUpdated, audit.ResourceTypeTenant, tenantID).
			WithChanges(auditapp.DiffChanges(
				map[string]any{"enabled": cur.OptedIn(), "source": source(cur.Mode), "provider": string(cur.Provider),
					"base_url": cur.BaseURL, "model": cur.ModelOverride, "key_set": cur.APIKey != "", "max_parallel": cur.MaxParallel,
					"sign_in": cur.SignIn, "calls_per_minute": cur.PerMinute, "answer_seconds": cur.AnswerSeconds, "own_monthly_tokens": cur.OwnMonthlyTokens,
					"header_names": strings.Join(cur.HeaderNames, ", "), "ca_sha256": caFP(cur.CAPEM)},
				map[string]any{"enabled": next.OptedIn(), "source": source(next.Mode), "provider": string(next.Provider),
					"base_url": next.BaseURL, "model": next.ModelOverride, "key_set": next.APIKey != "", "max_parallel": next.MaxParallel,
					"sign_in": next.SignIn, "calls_per_minute": next.PerMinute, "answer_seconds": next.AnswerSeconds, "own_monthly_tokens": next.OwnMonthlyTokens,
													"header_names": strings.Join(next.HeaderNames, ", "), "ca_sha256": caFP(next.CAPEM)})).
			WithMetadata("headers_changed", cur.HeadersEnc != next.HeadersEnc). // names above, never a value
			WithMetadata("key_changed", keyChanged).                            // never the key
			WithMetadata("real_data_ended", realDataEnded).
			WithMetadata("evidence_ended", evidenceEnded).
			WithMetadata("restricted_ended", restrictedEnded).
			WithMessage(auditMessage(cur, next, keyChanged)).
			WithSeverity(audit.SeverityCritical)
		s.logAudit(ctx, actx, event)
	}
	v := s.view(ctx, next)
	if realDataEnded {
		v.Ended = append(v.Ended, "real_data")
	}
	if evidenceEnded {
		v.Ended = append(v.Ended, "evidence")
	}
	if restrictedEnded {
		v.Ended = append(v.Ended, "restricted")
	}
	return v, nil
}

// caFP is the fingerprint of the connection's own certificate authorities.
func caFP(text string) string {
	if text == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func auditMessage(cur, next tenant.AISettings, keyChanged bool) string {
	switch {
	case cur.OptedIn() != next.OptedIn() && next.OptedIn():
		return "AI triage turned on: finding content may be sent to the AI provider"
	case cur.OptedIn() != next.OptedIn():
		return "AI triage turned off: finding content is no longer sent to the AI provider"
	case keyChanged:
		return "The organization's own AI provider key changed"
	case cur.OwnMonthlyTokens != next.OwnMonthlyTokens && cur.Mode == next.Mode:
		return "The organization's monthly stopping point for its own AI key changed"
	default:
		return "The organization's AI source or provider changed"
	}
}

// urlReason is what an organization reads about a refused base URL. A name that
// does not resolve and one that leads to an address that is not public get one
// answer: the difference would tell which names exist in the platform's network.
func urlReason(err error) string {
	if errors.Is(err, llm.ErrAddressNotAllowed) {
		return "the server name was not found, or its address is not public"
	}
	return strings.TrimPrefix(err.Error(), llm.ErrInvalidProvider.Error()+": ")
}

// checkComplete refuses an own provider that cannot work yet.
func (s *Service) checkComplete(ctx context.Context, a tenant.AISettings) error {
	_ = ctx
	if a.Provider == "" {
		return fmt.Errorf("%w: choose a provider to use your own", ErrInvalid)
	}
	if a.Provider.OwnAddress() {
		if a.BaseURL == "" || a.ModelOverride == "" {
			return fmt.Errorf("%w: a provider at your own address needs a base URL and a model", ErrInvalid)
		}
		return nil // the key is optional for it
	}
	if a.APIKey == "" {
		return fmt.Errorf("%w: set the provider's API key to use your own", ErrInvalid)
	}
	return nil
}

func (s *Service) logAudit(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, actx, event); err != nil {
		s.log.Error("failed to log audit event", "error", err, "action", event.Action)
	}
}

// TestResult is the answer of a connection test. Code is a fixed value, never
// the provider's text.
type TestResult struct {
	OK   bool
	Code string
	// JSONRefused: the server does not take the JSON option; it works without.
	JSONRefused bool
	// NoUsage: the server does not report tokens; they are estimated.
	NoUsage bool
	// Models, Model and Window: see llm.Checked.
	Models []string
	Model  string
	Window string
	// ListDenied: see llm.Checked.
	ListDenied bool
	// Format is the provider kind that answers at the address, when the chosen one
	// does not; see llm.Checked.
	Format string
}

// Test codes: these, and the names of llm.Problem.
const (
	TestOK                = "ok"
	TestInvalidURL        = "invalid_url"
	TestKeyRequired       = "key_required"
	TestNotConfigured     = "not_configured"
	TestChooseModel       = "choose_model" // the address works; no model was given
	TestBlockedAddress    = llm.ProblemBlockedAddress
	TestAuthFailed        = llm.ProblemAuthFailed
	TestRateLimited       = llm.ProblemRateLimited
	TestTimeout           = llm.ProblemTimeout
	TestProviderError     = llm.ProblemOther
	TestModelNotAvailable = llm.ProblemModelNotAvailable
	TestAccessDenied      = llm.ProblemAccessDenied
	TestQuota             = llm.ProblemQuota
	TestWrongAddress      = llm.ProblemWrongAddress
	TestNotAnAIAnswer     = llm.ProblemNotAnAIAnswer
	TestCertificate       = llm.ProblemCertificate
	TestNotSupported      = llm.ProblemNotSupported
)

// Test calls the provider without finding data (llm.Check). The values to test are the
// ones in "in" (what is on the form) over the stored ones; the stored key is
// used only when the provider, base URL, sign-in and extra headers are the stored ones. The call is
// server-side, SSRF-guarded and rate limited per organization.
func (s *Service) Test(ctx context.Context, tenantID string, in Update, actx auditapp.AuditContext) (TestResult, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return TestResult{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if !s.ownAllowed(ctx) {
		return TestResult{}, ErrOwnProviderNotAllowed
	}
	if !s.allow("test", tenantID, actx.ActorID) {
		return TestResult{}, ErrTooManyTests
	}
	cur, err := s.repo.Get(ctx, tid, tenant.AISettings{})
	if err != nil {
		return TestResult{}, err
	}
	next := cur
	if in.Provider != nil {
		next.Provider = tenant.LLMProvider(strings.TrimSpace(*in.Provider))
	}
	if in.BaseURL != nil {
		next.BaseURL = strings.TrimSpace(*in.BaseURL)
	}
	if in.Model != nil {
		next.ModelOverride = strings.TrimSpace(*in.Model)
	}
	if !next.Provider.OwnAddress() {
		next.BaseURL = ""
	}
	if err := in.connection(&next); err != nil {
		return TestResult{}, err
	}
	dropped, err := s.headers(in, cur, &next)
	if err != nil {
		return TestResult{}, err
	}
	res := TestResult{Code: TestKeyRequired}
	if !dropped {
		res = s.runTest(ctx, cur, next, in)
	}

	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAISettingsTested, audit.ResourceTypeTenant, tenantID).
		WithMetadata("provider", string(next.Provider)).WithMetadata("base_url", llm.ShownAddress(next.BaseURL)).
		WithMetadata("saved_values", in.APIKey == nil && next.ModelOverride == cur.ModelOverride && sameDestination(cur, next)).
		WithMetadata("ok", res.OK).WithMetadata("code", res.Code).WithMetadata("models_only", in.ModelsOnly).
		WithMessage("The organization's own AI provider was tested"))
	return res, nil
}

func (s *Service) runTest(ctx context.Context, cur, next tenant.AISettings, in Update) TestResult {
	provider, baseURL, model := string(next.Provider), next.BaseURL, next.ModelOverride
	if in.ModelsOnly {
		model = ""
	}
	if !next.Provider.IsValid() || (model != "" && !validModel(model)) {
		return TestResult{Code: TestNotConfigured}
	}
	var key string
	switch {
	case next.SignIn == llm.SignInNone:
	case in.APIKey != nil && strings.TrimSpace(*in.APIKey) != "":
		key = strings.TrimSpace(*in.APIKey)
		if !keyRE.MatchString(key) {
			return TestResult{Code: TestKeyRequired}
		}
	case in.APIKey != nil: // explicit empty: no key
	case cur.APIKey != "":
		// SECURITY: never send the stored key to another endpoint.
		if !sameDestination(cur, next) {
			return TestResult{Code: TestKeyRequired}
		}
		plain, err := s.encryptor.DecryptString(cur.APIKey)
		if err != nil {
			s.log.Error("organization AI key does not decrypt (was APP_ENCRYPTION_KEY rotated without rekey?)")
			return TestResult{Code: TestNotConfigured}
		}
		key = plain
	}
	if next.Provider.OwnAddress() {
		if baseURL == "" {
			return TestResult{Code: TestNotConfigured}
		}
		norm, err := llm.ValidateBaseURL(ctx, baseURL, false)
		if err != nil {
			if s.addressRefused(err) {
				return TestResult{Code: TestBlockedAddress}
			}
			return TestResult{Code: TestInvalidURL}
		}
		baseURL = norm
	} else if key == "" {
		return TestResult{Code: TestKeyRequired}
	}
	headers, err := s.openHeaders(next)
	if err != nil {
		s.log.Error("the extra headers of an organization's AI connection do not decrypt (was APP_ENCRYPTION_KEY rotated without rekey?)")
		return TestResult{Code: TestNotConfigured}
	}
	roots, _, err := llm.ParseAuthorities(next.CAPEM)
	if err != nil {
		s.log.Error("the certificate authority of an organization's AI connection does not read")
		return TestResult{Code: TestNotConfigured}
	}
	// SECURITY: AllowPrivate is never set for an organization.
	spec := llm.Spec{Provider: provider, Model: model, APIKey: key, BaseURL: baseURL,
		SignIn: next.SignIn, Headers: headers, Roots: roots, AnswerTime: time.Duration(next.AnswerSeconds) * time.Second,
		// SECURITY: a stored key or header is for the provider it was entered for.
		FindFormat: (key == "" || in.APIKey != nil) && (len(headers) == 0 || in.Headers != nil),
		ModelsOnly: in.ModelsOnly}
	cctx, cancel := context.WithTimeout(ctx, llm.CheckTime(spec))
	defer cancel()
	got, err := llm.Check(cctx, s.builder.BuildPlatformProvider, spec)
	switch {
	case errors.Is(err, llm.ErrProviderNotConfigured), errors.Is(err, llm.ErrInvalidProvider):
		return TestResult{Code: TestNotConfigured}
	case err != nil:
		return TestResult{Code: s.testCode(err, provider, baseURL), Models: got.Models, Format: got.Format}
	case got.ChooseModel:
		return TestResult{Code: TestChooseModel, Models: got.Models, ListDenied: got.ListDenied}
	}
	return TestResult{OK: true, Code: TestOK, JSONRefused: got.FormatRefused, NoUsage: got.UsageEstimated,
		Models: got.Models, Model: got.Model, Window: got.Window}
}

// addressRefused reports an address the platform does not connect to. SECURITY: the
// reason goes to the log only, the organization reads the same for each.
func (s *Service) addressRefused(err error) bool {
	if !errors.Is(err, llm.ErrAddressNotAllowed) {
		return false
	}
	s.log.Warn("the address of an organization's AI connection is refused", "error", logger.SanitizeError(err))
	return true
}

// testCode is the fixed code of a provider error. SECURITY: as long as nothing
// answered, an organization reads one code (see addressRefused).
func (s *Service) testCode(err error, provider, baseURL string) string {
	p := llm.Problem(err, provider, baseURL)
	switch p {
	case llm.ProblemNameNotFound, llm.ProblemBlockedAddress, llm.ProblemProxy, llm.ProblemConnectionRefused,
		llm.ProblemUnreachable, llm.ProblemNoConnection:
		s.log.Warn("an organization's AI connection does not connect", "problem", p, "error", logger.SanitizeError(err))
		return TestBlockedAddress
	}
	return p
}

// allow spends one try of the person and one of the organization: a burst of 3,
// then one every 5 seconds. A save counts for the person only.
func (s *Service) allow(what, tenantID, actorID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.limiters) > 10000 {
		s.limiters = map[string]*rate.Limiter{}
	}
	keys := []string{what + ":person:" + cmp.Or(actorID, tenantID)}
	if what == "test" {
		keys = append(keys, what+":organization:"+tenantID)
	}
	for _, k := range keys {
		l, ok := s.limiters[k]
		if !ok {
			l = rate.NewLimiter(rate.Every(5*time.Second), 3)
			s.limiters[k] = l
		}
		if !l.Allow() {
			return false
		}
	}
	return true
}
