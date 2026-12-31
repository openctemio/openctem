package tenant

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIMode represents how the tenant uses AI services. The API calls the same
// choice a source: platform, own (BYOK) or off.
type AIMode string

const (
	// AIModeDisabled means AI features are disabled.
	AIModeDisabled AIMode = "disabled"
	// AIModePlatform uses the platform's AI (included in subscription).
	AIModePlatform AIMode = "platform"
	// AIModeBYOK means tenant brings their own provider and key.
	AIModeBYOK AIMode = "byok"
)

// IsValid checks if the AI mode is valid.
func (m AIMode) IsValid() bool {
	switch m {
	case AIModeDisabled, AIModePlatform, AIModeBYOK:
		return true
	}
	return false
}

// LLMProvider represents supported LLM providers.
type LLMProvider string

const (
	LLMProviderClaude LLMProvider = "claude"
	LLMProviderOpenAI LLMProvider = "openai"
	// LLMProviderOpenAICompatible is any server speaking the OpenAI chat
	// completions API, at a base URL the organization sets (public only).
	LLMProviderOpenAICompatible LLMProvider = "openai_compatible"
	LLMProviderGemini           LLMProvider = "gemini"
	// LLMProviderAnthropicCompatible is any server speaking the Anthropic
	// Messages API, at a base URL the organization sets (public only).
	LLMProviderAnthropicCompatible LLMProvider = "anthropic_compatible"
	// LLMProviderOpenAIResponses is any server speaking the OpenAI Responses
	// API, at a base URL the organization sets (public only).
	LLMProviderOpenAIResponses LLMProvider = "openai_responses"
	// LLMProviderGeminiCompatible is any server speaking the Google Gemini API,
	// at a base URL the organization sets (public only).
	LLMProviderGeminiCompatible LLMProvider = "gemini_compatible"
)

// AISignInNone is the sign-in of a connection that needs no key
// (AISettings.SignIn).
const AISignInNone = "none"

// OwnAddress reports a provider whose address the administrator enters.
func (p LLMProvider) OwnAddress() bool {
	switch p {
	case LLMProviderOpenAICompatible, LLMProviderAnthropicCompatible, LLMProviderOpenAIResponses,
		LLMProviderGeminiCompatible:
		return true
	}
	return false
}

// IsValid checks if the LLM provider is valid.
func (p LLMProvider) IsValid() bool {
	switch p {
	case LLMProviderClaude, LLMProviderOpenAI, LLMProviderOpenAICompatible, LLMProviderAnthropicCompatible,
		LLMProviderOpenAIResponses, LLMProviderGemini, LLMProviderGeminiCompatible:
		return true
	}
	return false
}

// AISettings is an organization's AI triage configuration, stored in
// tenant_ai_settings (docs/architecture/ai-triage.md).
type AISettings struct {
	// Mode determines how AI is used: disabled, platform, or byok.
	Mode AIMode

	// Own provider (BYOK), used when Mode = byok.
	Provider      LLMProvider
	BaseURL       string // a provider with an own address only; public https
	ModelOverride string
	// APIKey is the ENCRYPTED key (APP_ENCRYPTION_KEY); it never leaves the
	// server. KeyLast4, KeyUpdatedAt and KeyUpdatedBy describe it for display.
	APIKey       string
	KeyLast4     string
	KeyUpdatedAt *time.Time
	KeyUpdatedBy string
	// MaxParallel is how many calls the own provider gets at the same time;
	// 0: the default of its kind.
	MaxParallel int
	// SignIn is where the key goes at an own address: empty for the way of the
	// format, "bearer", "none", or the name of a header.
	SignIn string
	// HeadersEnc are extra headers for an own address, ENCRYPTED like the key (a
	// JSON object of name and value); HeaderNames is all that is shown of them.
	HeadersEnc  string
	HeaderNames []string
	// CAPEM are certificate authorities (PEM) trusted for an own address only,
	// beside the system's.
	CAPEM string
	// PerMinute is how many requests a minute the own provider gets from each
	// API process (0: the platform's limit). AnswerSeconds is how long an answer
	// may take (0: the default).
	PerMinute     int
	AnswerSeconds int
	// OwnMonthlyTokens is the organization's own stopping point for calls with
	// its own key; 0: none. The platform's monthly limit does not apply to them.
	OwnMonthlyTokens int64
	UpdatedAt        *time.Time
	UpdatedBy        string

	// Auto-triage policy.
	AutoTriageEnabled      bool     // auto-triage new findings
	AutoTriageSeverities   []string // critical, high, ...
	AutoTriageDelaySeconds int      // delay before auto-triage (for dedup)
	AutoTriageBy           string   // the person it counts by (a user id)
	// StoredPolicy is the policy as it is stored, for a write that must not go
	// over another one. Empty: the organization has no settings yet.
	StoredPolicy string

	// Consent. Finding content goes to an AI provider only after an
	// organization administrator turned AI triage on: EnabledAt is when,
	// EnabledBy is who (a user id, or AIEnabledByUpgrade for organizations
	// that used AI triage before consent existed). nil EnabledAt: off.
	EnabledAt *time.Time
	EnabledBy string

	// Internal is the platform's model as its administrator marked it. It is
	// not the organization's: the store never holds it, the reader adds it
	// (docs/specs/ai-internal-platform-model.md).
	Internal AIInternalModel
}

// AIInternalModel says whether the platform's model runs inside the network of
// whoever runs the platform.
type AIInternalModel struct {
	// Mark identifies one marking of one address; empty: not marked. A new
	// marking has a new one, so a choice made for an old one never counts.
	Mark string
	// RunBy is who runs the model, as organizations read it.
	RunBy string
	// EndedAt is when the last mark ended.
	EndedAt *time.Time
}

// AIEnabledByUpgrade marks the consent of an organization that already used
// AI triage when organization consent was introduced (migration).
const AIEnabledByUpgrade = "upgrade"

// OptedIn reports whether an organization administrator turned AI triage on.
func (s AISettings) OptedIn() bool { return s.EnabledAt != nil }

// EffectiveMode is the mode that applies: disabled until the organization
// opted in, platform when no mode was chosen.
func (s AISettings) EffectiveMode() AIMode {
	if !s.OptedIn() || s.Mode == AIModeDisabled {
		return AIModeDisabled
	}
	if s.Mode == "" {
		return AIModePlatform
	}
	return s.Mode
}

// AIPayer is whose key pays for an AI call. It decides which monthly count a
// call adds to and which limit can stop it, and comes from the very settings or
// connection the provider of that call was built from.
type AIPayer string

const (
	// AIPayerPlatform is a call with the platform's key.
	AIPayerPlatform AIPayer = "platform"
	// AIPayerOrganization is a call with the organization's own key, or on its
	// own AI worker.
	AIPayerOrganization AIPayer = "organization"
)

// Payer is who pays for calls to the provider built from these settings.
func (s AISettings) Payer() AIPayer {
	if s.Mode == AIModeBYOK {
		return AIPayerOrganization
	}
	return AIPayerPlatform
}

// SetOptIn records the organization's consent (on) or withdraws it (off).
func (s *AISettings) SetOptIn(on bool, by string, at time.Time) {
	if !on {
		s.EnabledAt, s.EnabledBy = nil, ""
		return
	}
	at = at.UTC()
	s.EnabledAt, s.EnabledBy = &at, by
}

// Validate validates AI settings.
func (s *AISettings) Validate() error {
	if s.Mode != "" && !s.Mode.IsValid() {
		return fmt.Errorf("%w: invalid AI mode", shared.ErrValidation)
	}
	if s.Mode == AIModeBYOK {
		if s.Provider == "" {
			return fmt.Errorf("%w: provider is required for an own provider", shared.ErrValidation)
		}
		if !s.Provider.IsValid() {
			return fmt.Errorf("%w: invalid LLM provider", shared.ErrValidation)
		}
		if s.Provider.OwnAddress() {
			if s.BaseURL == "" || s.ModelOverride == "" {
				return fmt.Errorf("%w: base_url and model are required for a provider at your own address", shared.ErrValidation)
			}
			if u, err := url.ParseRequestURI(s.BaseURL); err != nil || u.Scheme != "https" {
				return fmt.Errorf("%w: invalid base URL (https required)", shared.ErrValidation)
			}
		}
	}
	validSeverities := map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
	for _, sev := range s.AutoTriageSeverities {
		if !validSeverities[sev] {
			return fmt.Errorf("%w: invalid severity: %s", shared.ErrValidation, sev)
		}
	}
	if s.AutoTriageDelaySeconds < 0 {
		return fmt.Errorf("%w: auto_triage_delay_seconds must be non-negative", shared.ErrValidation)
	}
	return nil
}

// AISettingsRepository stores the organization's AI settings (one row per
// organization).
type AISettingsRepository interface {
	// Get returns the organization's settings. An organization with no row
	// gets defaults; a stored policy overrides the defaults key by key (an
	// explicit "auto-triage off" always wins over a platform default).
	Get(ctx context.Context, tenantID shared.ID, defaults AISettings) (AISettings, error)
	// Save writes the source, provider, key and consent. The auto-triage
	// policy is not touched. expected is the UpdatedAt the caller read (nil
	// when it read no row): when the stored row has changed since, nothing is
	// written and the error wraps shared.ErrConflict.
	Save(ctx context.Context, tenantID shared.ID, s AISettings, expected *time.Time) error
}
