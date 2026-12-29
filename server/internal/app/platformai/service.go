// Package platformai is the platform's own AI provider: the provider, model
// and API key that organizations in "platform" AI mode use, set by a
// platform administrator in the console (Settings > AI provider) instead of
// AI_PLATFORM_PROVIDER, AI_PLATFORM_MODEL and ANTHROPIC/OPENAI/GEMINI_API_KEY
// and a restart. Organizations can always bring their own key instead.
//
// It is off by default: nothing is sent to an AI provider until an
// administrator turns it on with a key. A platform key is a cost and a
// subprocessor of every organization's findings, so a change needs a super
// admin, a fresh confirmation, a reason, a critical audit row and a notice
// to every administrator. The key is encrypted with APP_ENCRYPTION_KEY and
// write-only.
//
// The environment pins the provider: when any of ANTHROPIC_API_KEY,
// OPENAI_API_KEY or GEMINI_API_KEY is set, the environment configuration is
// used and the console shows it as locked.
//
// Design: docs/rfcs/RFC-079-console-platform-settings.md.
package platformai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SettingKey is the platform_settings key.
const SettingKey = "ai.platform"

// OrgPolicyKey is the platform_settings key of the policy on organizations'
// own providers.
const OrgPolicyKey = "ai.org_policy"

// ActionOrgPolicyChanged is the admin audit action of a change of that policy.
const ActionOrgPolicyChanged = "platform.ai_org_policy_changed"

// ActionTested is the admin audit action of a connection test.
const ActionTested = "platform.ai_provider_tested"

// ActionChanged is the admin audit action of a change.
const ActionChanged = "platform.ai_provider_changed"

// Providers the platform can use.
var Providers = []string{"claude", "openai", "gemini", llm.ProviderOpenAICompatible, llm.ProviderAnthropicCompatible,
	llm.ProviderOpenAIResponses, llm.ProviderGeminiCompatible}

// maxAllowedModels bounds the model allow-list.
const maxAllowedModels = 50

// EnvKeys are the environment variables that pin the provider.
var EnvKeys = []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"}

// Errors of the service.
var (
	ErrLockedByEnvironment = errors.New("the platform AI provider is set by the server configuration (ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY)")
	ErrInvalid             = fmt.Errorf("%w: invalid AI provider settings", shared.ErrValidation)
	ErrKeyAgain            = fmt.Errorf("%w: enter the key again: it was entered for another destination", ErrInvalid)
	// ErrHeadersAgain: like the key, extra headers belong to one destination.
	ErrHeadersAgain  = fmt.Errorf("%w: enter the extra headers again: they were entered for another destination", ErrInvalid)
	ErrNoActor       = errors.New("an AI provider change needs an administrator")
	ErrNotConfigured = errors.New("the platform AI provider is not configured")
	// ErrTooManyTests is returned above the rate of one administrator.
	ErrTooManyTests = errors.New("too many connection tests, wait a few seconds")
	errIncomplete   = fmt.Errorf("%w: choose a provider and a model and set its key (a server at an own address: its base URL) to turn platform AI on", ErrInvalid)
)

var keyRE = regexp.MustCompile(`^[\x21-\x7e]{8,512}$`)

func validModel(m string) bool { return llm.ValidModel(m) }

// orgPolicy is the platform policy on organizations' own AI providers. A
// missing value means allowed: security and privacy are never behind a grant, and
// an organization's own key lowers the platform's cost.
type orgPolicy struct {
	AllowOwnProvider *bool `json:"allow_own_provider,omitempty"`
}

type stored struct {
	Enabled      bool   `json:"enabled"`
	Provider     string `json:"provider,omitempty"`
	Model        string `json:"model,omitempty"`
	KeyEncrypted string `json:"key_encrypted,omitempty"`
	// BaseURL is the OpenAI-compatible server (openai_compatible only).
	BaseURL string `json:"base_url,omitempty"`
	// AllowPrivate lets the base URL be on a private network (RFC1918 / ULA)
	// and plain http: a self-hosted model server. Never applies to an
	// organization's own provider.
	AllowPrivate bool `json:"allow_private,omitempty"`
	// AllowedModels, when not empty, limits the models the platform
	// provider (and an organization that picks a model on it) may use.
	AllowedModels []string `json:"allowed_models,omitempty"`
	// MaxParallel is how many calls the provider gets at the same time, over
	// every organization (0: the default of its kind).
	MaxParallel int `json:"max_parallel,omitempty"`
	// SignIn is where the key goes at an own address (llm.ValidateSignIn).
	SignIn string `json:"sign_in,omitempty"`
	// PerMinute is how many requests a minute the connection gets from each API
	// process, TenantPerMinute the share of one organization (0: the server
	// configuration). AnswerSeconds is how long an answer may take (0: the
	// default).
	PerMinute       int `json:"calls_per_minute,omitempty"`
	TenantPerMinute int `json:"tenant_calls_per_minute,omitempty"`
	AnswerSeconds   int `json:"answer_seconds,omitempty"`
	// CAPEM are certificate authorities trusted for this connection only,
	// beside the system's.
	CAPEM string `json:"ca_pem,omitempty"`
	// HeadersEncrypted are the extra headers of an own address (a JSON object of
	// name and value, encrypted like the key), HeaderNames all that is shown of
	// them, HeadersFP their keyed fingerprint, kept like KeyFP.
	HeadersEncrypted string   `json:"headers_encrypted,omitempty"`
	HeaderNames      []string `json:"header_names,omitempty"`
	HeadersFP        string   `json:"headers_fp,omitempty"`
	// KeyFP is the keyed fingerprint of the stored key (see destination), kept
	// so an unchanged key keeps its fingerprint across an encryption rekey.
	KeyFP string `json:"key_fp,omitempty"`
	// AppliedDestination is the canonical destination last saved while
	// turned on: a later enabled save with another destination needs a
	// second super admin. Turning off keeps it, so turning back on with the
	// same destination needs none.
	AppliedDestination string `json:"applied_destination,omitempty"`
	// Internal is the mark of this address as an internal model;
	// InternalEndedAt is when the last mark ended (internal.go).
	Internal        *internalMark `json:"internal,omitempty"`
	InternalEndedAt *time.Time    `json:"internal_ended_at,omitempty"`
	// Moves counts the changes of provider, address or model, so that going back
	// to an earlier one is a change too (tenant.PlatformConnectionName).
	Moves int `json:"moves,omitempty"`
}

// usable reports whether the stored configuration can make a call: an
// server at an own address may run without a key, any other provider needs one.
func (st stored) usable() bool {
	if st.Provider == "" || st.Model == "" {
		return false
	}
	if llm.OwnAddress(st.Provider) {
		return st.BaseURL != ""
	}
	return st.KeyEncrypted != ""
}

// testable reports settings a test can use: a server says itself which models it has.
func (st stored) testable() bool {
	return st.usable() || (llm.OwnAddress(st.Provider) && st.BaseURL != "")
}

// listable reports settings the names of the models can be read with.
func (st stored) listable() bool {
	return st.testable() || (st.Provider != "" && !llm.OwnAddress(st.Provider) && st.KeyEncrypted != "")
}

// Platform is the configuration the AI client uses.
type Platform = llm.Spec

// open is the stored configuration with its key, its extra headers and its
// certificate authorities, and the only way from what is stored to a connection.
// SECURITY: an error is never "go on without them": the request could then reach
// another receiver behind the same address.
func (s *Service) open(st stored) (Platform, error) {
	p := Platform{Provider: st.Provider, Model: st.Model, BaseURL: st.BaseURL, AllowPrivate: st.AllowPrivate,
		SignIn: st.SignIn, AnswerTime: time.Duration(st.AnswerSeconds) * time.Second}
	var err error
	if st.KeyEncrypted != "" {
		if p.APIKey, err = s.encryptor.DecryptString(st.KeyEncrypted); err != nil {
			return Platform{}, errors.New("the key does not decrypt (was APP_ENCRYPTION_KEY rotated without rekey?)")
		}
	}
	if p.Headers, err = s.openHeaders(st); err != nil {
		return Platform{}, errors.New("the extra headers do not decrypt (was APP_ENCRYPTION_KEY rotated without rekey?)")
	}
	if st.CAPEM != "" {
		// SECURITY: authorities that do not read are an error, never "trust the
		// system's instead".
		if p.Roots, _, err = llm.ParseAuthorities(st.CAPEM); err != nil {
			return Platform{}, fmt.Errorf("the certificate authority does not read: %w", err)
		}
	}
	return p, nil
}

func (s *Service) openHeaders(st stored) (map[string]string, error) {
	if st.HeadersEncrypted == "" {
		return nil, nil
	}
	plain, err := s.encryptor.DecryptString(st.HeadersEncrypted)
	if err != nil {
		return nil, err
	}
	return llm.ParseHeaders(plain)
}

// headers settles the extra headers of next. SECURITY: their values are secrets
// like the key, so stored ones go only where they were entered for; dropped
// reports that they were left out because of that.
func (s *Service) headers(in Input, prev stored, next *stored) (dropped bool, err error) {
	if !llm.OwnAddress(next.Provider) {
		return false, nil
	}
	if in.Headers == nil {
		if prev.HeadersEncrypted == "" {
			return false, nil
		}
		same := *next
		same.HeadersFP = prev.HeadersFP
		if !prev.sameDestination(same) {
			return true, nil
		}
		next.HeadersEncrypted, next.HeaderNames, next.HeadersFP = prev.HeadersEncrypted, prev.HeaderNames, prev.HeadersFP
		return false, nil
	}
	h, err := llm.ValidateHeaders(next.Provider, next.SignIn, *in.Headers)
	if err != nil {
		return false, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), llm.ErrInvalidProvider.Error()+": "))
	}
	if len(h) == 0 {
		return false, nil
	}
	next.HeaderNames = llm.HeaderNames(h)
	// The same ones again are no change: ciphertext and fingerprint stay.
	if old, err := s.openHeaders(prev); err == nil && maps.Equal(old, h) {
		next.HeadersEncrypted, next.HeadersFP = prev.HeadersEncrypted, prev.HeadersFP
		return false, nil
	}
	raw, err := json.Marshal(h) // sorted by name
	if err != nil {
		return false, fmt.Errorf("encode AI headers: %w", err)
	}
	if next.HeadersFP, err = s.fingerprint("platform-ai-headers", string(raw)); err != nil {
		return false, err
	}
	if next.HeadersEncrypted, err = s.encryptor.EncryptString(string(raw)); err != nil {
		return false, fmt.Errorf("encrypt AI headers: %w", err)
	}
	return false, nil
}

// caFP is the fingerprint of the connection's own certificate authorities.
func (st stored) caFP() string {
	if st.CAPEM == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(st.CAPEM))
	return hex.EncodeToString(sum[:])
}

// sameDestination reports whether a key entered for st may be used by next.
func (st stored) sameDestination(next stored) bool {
	return st.Provider == next.Provider && st.BaseURL == next.BaseURL && st.AllowPrivate == next.AllowPrivate &&
		st.SignIn == next.SignIn && st.CAPEM == next.CAPEM && st.HeadersFP == next.HeadersFP
}

// target is the approval target of the destination.
func (st stored) target(keyFP string) string {
	return admin.PlatformAIDestinationTargetVia(st.Provider, st.BaseURL, st.AllowPrivate, keyFP,
		admin.PlatformAIVia{SignIn: st.SignIn, CAFP: st.caFP(), HeadersFP: st.HeadersFP, HeaderNames: st.HeaderNames})
}

// Settings is what an administrator sees: never the key.
type Settings struct {
	Enabled       bool
	Provider      string
	Model         string
	BaseURL       string
	AllowPrivate  bool
	AllowedModels []string
	// MaxParallel is the chosen number (0: none), Parallel the one that applies.
	MaxParallel         int
	Parallel            int
	SignIn              string
	PerMinute           int
	TenantPerMinute     int
	AnswerSeconds       int
	CAPEM               string
	Authorities         []llm.Authority
	HeaderNames         []string
	KeySet              bool
	LockedByEnvironment bool
	// Internal is the mark in force (nil: not marked); MayBeInternal reports
	// whether this provider can be marked.
	Internal      *InternalMark
	MayBeInternal bool
	Version       int
	UpdatedAt     time.Time
	UpdatedBy     *shared.ID
}

// Input is a change. APIKey: nil keeps the stored key, "" removes it, any
// other value replaces it.
type Input struct {
	Enabled  bool
	Provider string
	Model    string
	APIKey   *string
	Reason   string
	// BaseURL, AllowPrivate and AllowedModels: see stored.
	BaseURL       string
	AllowPrivate  bool
	AllowedModels []string
	MaxParallel   int
	// SignIn, the limits and CAPEM: see stored.
	SignIn          string
	PerMinute       int
	TenantPerMinute int
	AnswerSeconds   int
	CAPEM           string
	// Headers are the extra headers of an own address: nil keeps the stored
	// ones, any other value replaces them all (an empty one removes them).
	Headers *map[string]string
	// ModelsOnly lets Test read the names of the models and ask no question; Model and
	// AllowedModels play no part. A save does not use it.
	ModelsOnly bool
	// onlyTested: nothing is saved, so the model may still be missing.
	onlyTested bool
}

// Tester sends one minimal request with a configuration (the AI client
// factory); nil error means the provider accepted the key.
type Tester func(ctx context.Context, p Platform) (TestAnswer, error)

// TestAnswer is what a test found out; with an error, Models and Format may be set.
type TestAnswer struct {
	// JSONRefused: the server does not take the JSON option; it works without.
	JSONRefused bool
	// UsageMissing: the server does not report tokens; they are estimated.
	UsageMissing bool
	// Models, Model, ChooseModel, ListDenied and Window: see llm.Checked.
	Models      []string
	Model       string
	ChooseModel bool
	ListDenied  bool
	Window      string
	// Format is the provider kind that answers, with an error: see llm.Checked.
	Format string
}

// Service reads and changes the platform AI provider.
type Service struct {
	store       *consolesetting.Store[stored]
	policy      *consolesetting.Store[orgPolicy]
	encryptor   crypto.Encryptor
	recorder    *consolesetting.Recorder
	envLocked   bool
	envProvider string
	envModel    string
	envParallel int
	tester      Tester
	log         *logger.Logger
	now         func() time.Time

	mu    sync.Mutex
	tests map[shared.ID]*rate.Limiter // by administrator
}

// NewService creates the service. envLocked reports that an environment key
// is set; envProvider and envModel are then shown as the configuration.
func NewService(repo platformsetting.Repository, encryptor crypto.Encryptor, recorder *consolesetting.Recorder,
	envLocked bool, envProvider, envModel string, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{store: consolesetting.NewStore[stored](repo, SettingKey),
		policy: consolesetting.NewStore[orgPolicy](repo, OrgPolicyKey), encryptor: encryptor, recorder: recorder,
		envLocked: envLocked, envProvider: envProvider, envModel: envModel, log: log.With("service", "platform_ai"), now: time.Now,
		tests: map[shared.ID]*rate.Limiter{}}
}

// SetTester wires the key test.
func (s *Service) SetTester(t Tester) { s.tester = t }

// LockedByEnvironment reports whether an environment key pins the provider.
func (s *Service) LockedByEnvironment() bool { return s.envLocked }

// Platform returns the console configuration when it is on and usable. It
// never reports the environment configuration (the client reads that
// itself). A key that does not decrypt is "not usable" and logged.
func (s *Service) Platform(ctx context.Context) (Platform, bool) {
	if s.envLocked {
		return Platform{}, false
	}
	st, _, err := s.store.Get(ctx)
	if err != nil {
		s.log.Warn("platform AI setting unreadable; platform AI off", "error", err)
		return Platform{}, false
	}
	if !st.Enabled || !st.usable() {
		return Platform{}, false
	}
	p, err := s.open(st)
	if err != nil {
		s.log.Error("the platform AI provider cannot be used; platform AI off", "error", err)
		return Platform{}, false
	}
	return p, true
}

// PlatformConnection implements llm.PlatformSource.
func (s *Service) PlatformConnection(ctx context.Context) (llm.Connection, bool) {
	p, ok := s.Platform(ctx)
	if !ok {
		return llm.Connection{}, false
	}
	c := llm.Connection{Spec: p}
	if st, _, err := s.store.Get(ctx); err == nil {
		c.Parallel, c.PerMinute, c.TenantPerMinute = st.MaxParallel, st.PerMinute, st.TenantPerMinute
	}
	return c, true
}

var _ llm.PlatformSource = (*Service)(nil)

// Destination names where questions to the platform's model go, without a
// secret. It changes with everything that leads elsewhere; empty while the
// server configuration sets the provider.
func (s *Service) Destination(ctx context.Context) (string, error) {
	if s.envLocked {
		return "", nil
	}
	st, _, err := s.store.Get(ctx)
	if err != nil {
		return "", err
	}
	return st.target(""), nil
}

// SavedAt is when the settings of the platform's model were last saved; zero
// while the server configuration sets the provider.
func (s *Service) SavedAt(ctx context.Context) (time.Time, error) {
	if s.envLocked {
		return time.Time{}, nil
	}
	_, m, err := s.store.Get(ctx)
	return m.UpdatedAt, err
}

// PlatformAIEndpoint is the own address of the platform
// provider and whether it may be on a private network.
func (s *Service) PlatformAIEndpoint(ctx context.Context) (baseURL string, allowPrivate bool) {
	p, _ := s.Platform(ctx)
	return p.BaseURL, p.AllowPrivate
}

// SetEnvParallel is the number the server configuration sets
// (AI_PLATFORM_MAX_PARALLEL), shown while it also sets the provider.
func (s *Service) SetEnvParallel(n int) { s.envParallel = n }

// ModelAllowed reports whether model may be used on the platform provider:
// always when no allow-list is set.
func (s *Service) ModelAllowed(ctx context.Context, model string) bool {
	st, _, err := s.store.Get(ctx)
	if err != nil || len(st.AllowedModels) == 0 {
		return err == nil
	}
	return slices.Contains(st.AllowedModels, model)
}

// PlatformAI is Platform in the shape the AI client factory asks for.
func (s *Service) PlatformAI(ctx context.Context) (provider, model, apiKey string, ok bool) {
	p, ok := s.Platform(ctx)
	return p.Provider, p.Model, p.APIKey, ok
}

// Enabled reports whether the console turned platform AI on with a key.
func (s *Service) Enabled(ctx context.Context) bool {
	_, ok := s.Platform(ctx)
	return ok
}

// Get returns the settings without the key.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	if s.envLocked {
		return Settings{Enabled: true, Provider: s.envProvider, Model: s.envModel, KeySet: true, LockedByEnvironment: true,
			Parallel: llm.PlacesFor(s.envParallel, s.envProvider)}, nil
	}
	st, m, err := s.store.Get(ctx)
	if err != nil {
		return Settings{}, err
	}
	return Settings{Enabled: st.Enabled, Provider: st.Provider, Model: st.Model, BaseURL: st.BaseURL,
		AllowPrivate: st.AllowPrivate, AllowedModels: st.AllowedModels, KeySet: st.KeyEncrypted != "",
		Internal: st.Internal.view(), MayBeInternal: st.mayBeInternal(),
		MaxParallel: st.MaxParallel, Parallel: llm.PlacesFor(st.MaxParallel, st.Provider),
		SignIn: st.SignIn, PerMinute: st.PerMinute, TenantPerMinute: st.TenantPerMinute, AnswerSeconds: st.AnswerSeconds, CAPEM: st.CAPEM, Authorities: llm.Authorities(st.CAPEM), HeaderNames: st.HeaderNames,
		Version: m.Version, UpdatedAt: m.UpdatedAt, UpdatedBy: m.UpdatedBy}, nil
}

// Update replaces the settings. The caller checked the actor's role and a
// fresh confirmation. expectedVersion is the version read (0: nothing
// stored).
func (s *Service) Update(ctx context.Context, actor *admin.AdminUser, in Input, expectedVersion int, ip, userAgent string) (Settings, error) {
	if actor == nil {
		return Settings{}, ErrNoActor
	}
	if s.envLocked {
		return Settings{}, ErrLockedByEnvironment
	}
	reason, err := consolesetting.CheckReason(in.Reason)
	if err != nil {
		return Settings{}, err
	}
	pl, err := s.plan(ctx, in)
	if err != nil {
		return Settings{}, err
	}
	prev, next, keyChanged := pl.prev, pl.next, pl.keyChanged
	next.keepMark(prev, s.now())
	if next.Enabled {
		next.AppliedDestination = pl.target
	}
	if _, err := s.store.Put(ctx, next, expectedVersion, actor.ID()); err != nil {
		return Settings{}, err
	}
	s.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionChanged, Key: SettingKey, Title: "Platform AI provider",
		Method: http.MethodPut, Path: "/api/v1/admin/settings/ai", Reason: reason,
		Details: map[string]any{
			"previous_enabled": prev.Enabled, "enabled": next.Enabled,
			"previous_provider": prev.Provider, "provider": next.Provider,
			"previous_model": prev.Model, "model": next.Model,
			"previous_base_url": prev.BaseURL, detailBaseURL: next.BaseURL,
			"previous_allow_private": prev.AllowPrivate, "allow_private": next.AllowPrivate,
			"allowed_models":        next.AllowedModels,
			"previous_max_parallel": prev.MaxParallel, "max_parallel": next.MaxParallel,
			"previous_sign_in": prev.SignIn, "sign_in": next.SignIn,
			"previous_calls_per_minute": prev.PerMinute, "calls_per_minute": next.PerMinute,
			"previous_tenant_calls_per_minute": prev.TenantPerMinute, "tenant_calls_per_minute": next.TenantPerMinute,
			"previous_answer_seconds": prev.AnswerSeconds, "answer_seconds": next.AnswerSeconds,
			"previous_ca_sha256": prev.caFP(), "ca_sha256": next.caFP(),
			"previous_header_names": strings.Join(prev.HeaderNames, ", "), "header_names": strings.Join(next.HeaderNames, ", "),
			"headers_changed":     prev.HeadersFP != next.HeadersFP, // never a value
			"internal_mark_ended": prev.Internal != nil && next.Internal == nil,
			// Never the value: only that it changed.
			"key_changed": keyChanged || (prev.KeyEncrypted != "" && next.KeyEncrypted == ""),
		},
		Critical: true, Notify: true,
	}, ip, userAgent)
	return s.Get(ctx)
}

// plan is a validated change: the stored state before and after it.
type plan struct {
	prev, next stored
	keyChanged bool
	// target is the approval target of next's destination.
	target string
}

// plan validates in and builds the state it would store. It changes nothing.
func (s *Service) plan(ctx context.Context, in Input) (plan, error) {
	var err error
	in.Provider, in.Model = strings.TrimSpace(in.Provider), strings.TrimSpace(in.Model)
	if in.Provider != "" && !slices.Contains(Providers, in.Provider) {
		return plan{}, fmt.Errorf("%w: the provider must be one of %s", ErrInvalid, strings.Join(Providers, ", "))
	}
	if in.Model != "" && !validModel(in.Model) {
		return plan{}, fmt.Errorf("%w: the model name has an unexpected shape", ErrInvalid)
	}
	models, err := cleanModels(in.AllowedModels)
	if err != nil {
		return plan{}, err
	}
	if len(models) > 0 && in.Model != "" && !slices.Contains(models, in.Model) {
		return plan{}, fmt.Errorf("%w: the model must be one of the allowed models", ErrInvalid)
	}
	if in.MaxParallel < 0 || in.MaxParallel > llm.MaxPlaces {
		return plan{}, fmt.Errorf("%w: requests at the same time must be from 1 to %d", ErrInvalid, llm.MaxPlaces)
	}
	in.BaseURL = strings.TrimSpace(in.BaseURL)
	in.CAPEM = strings.TrimSpace(in.CAPEM)
	if err := checkConnection(&in); err != nil {
		return plan{}, err
	}
	if llm.OwnAddress(in.Provider) {
		// SECURITY: a private address is reachable only with the explicit
		// toggle, never loopback, link-local or cloud metadata.
		entered := in.BaseURL
		in.BaseURL, err = llm.ValidateBaseURL(ctx, entered, in.AllowPrivate)
		if errors.Is(err, httpsec.ErrUnresolvable) {
			return plan{}, &addressError{llm.ProblemNameNotFound,
				fmt.Errorf("%w: the name in the base URL was not found; check its spelling, and that this server can look it up", ErrInvalid)}
		}
		if err != nil {
			refused := fmt.Errorf("%w: %s%s", ErrInvalid, strings.TrimPrefix(err.Error(), llm.ErrInvalidProvider.Error()+": "), privateHint(entered, in.AllowPrivate))
			if errors.Is(err, llm.ErrAddressNotAllowed) {
				return plan{}, &addressError{llm.ProblemBlockedAddress, refused}
			}
			return plan{}, refused
		}
	} else {
		in.BaseURL, in.AllowPrivate, in.SignIn, in.CAPEM = "", false, "", ""
	}
	prev, _, err := s.store.Fresh(ctx)
	if err != nil {
		return plan{}, err
	}
	next := stored{Enabled: in.Enabled, Provider: in.Provider, Model: in.Model, KeyEncrypted: prev.KeyEncrypted,
		BaseURL: in.BaseURL, AllowPrivate: in.AllowPrivate, AllowedModels: models, MaxParallel: in.MaxParallel,
		SignIn: in.SignIn, PerMinute: in.PerMinute, TenantPerMinute: in.TenantPerMinute, AnswerSeconds: in.AnswerSeconds, CAPEM: in.CAPEM,
		KeyFP: prev.KeyFP, AppliedDestination: prev.AppliedDestination}
	headersDropped, err := s.headers(in, prev, &next)
	if err != nil {
		return plan{}, err
	}
	keyChanged := false
	if in.APIKey != nil {
		keyChanged = true
		next.KeyEncrypted = ""
		if v := strings.TrimSpace(*in.APIKey); v != "" {
			if !keyRE.MatchString(v) {
				return plan{}, fmt.Errorf("%w: the API key must be 8-512 printable characters without spaces", ErrInvalid)
			}
			enc, err := s.encryptor.EncryptString(v)
			if err != nil {
				return plan{}, fmt.Errorf("encrypt AI key: %w", err)
			}
			next.KeyEncrypted = enc
		}
	}
	// SECURITY: a key is sent only to the destination it was entered for.
	keyDropped := prev.KeyEncrypted != "" && !keyChanged && !prev.sameDestination(next)
	if keyDropped || next.SignIn == llm.SignInNone {
		next.KeyEncrypted = ""
	}
	if next.Enabled && keyDropped && next.SignIn != llm.SignInNone {
		// It would go on without a key; the administrator should know why.
		return plan{}, ErrKeyAgain
	}
	if next.Enabled && headersDropped {
		return plan{}, ErrHeadersAgain
	}
	enough := next.usable
	switch {
	case in.onlyTested && in.ModelsOnly:
		enough = next.listable
	case in.onlyTested:
		enough = next.testable
	}
	if next.Enabled && !enough() {
		return plan{}, errIncomplete
	}
	switch {
	case next.KeyEncrypted == "":
		next.KeyFP = ""
	case keyChanged:
		fp, ferr := s.fingerprint(keyLabel, *in.APIKey)
		if ferr != nil {
			return plan{}, ferr
		}
		next.KeyFP = fp
	case next.KeyFP == "":
		// Settings saved before fingerprints were kept: derive it once.
		if plain, derr := s.encryptor.DecryptString(next.KeyEncrypted); derr == nil {
			fp, ferr := s.fingerprint(keyLabel, plain)
			if ferr != nil {
				return plan{}, ferr
			}
			next.KeyFP = fp
		}
	}
	return plan{prev: prev, next: next, keyChanged: keyChanged,
		target: next.target(next.KeyFP)}, nil
}

// ErrNoFingerprint is returned when the encryption backend cannot produce a
// keyed fingerprint. The destination approval binds the key through that
// fingerprint, so without it a key swap could not be told from no change: the
// save is refused rather than approved against a constant.
var ErrNoFingerprint = errors.New("platformai: the encryption backend cannot fingerprint the API key")

// keyLabel separates the fingerprints of API keys from others.
const keyLabel = "platform-ai-key"

// fingerprint is the keyed fingerprint of a secret (a plain hash of one is never
// stored or shown).
func (s *Service) fingerprint(label, secret string) (string, error) {
	f, ok := s.encryptor.(crypto.Fingerprinter)
	if !ok {
		return "", ErrNoFingerprint
	}
	return f.SecretFingerprint(label, strings.TrimSpace(secret)), nil
}

// appliedTarget is the destination last applied while turned on. Settings
// saved before it was kept count as applied when they are on today.
func (s *Service) appliedTarget(prev stored) string {
	if prev.AppliedDestination != "" {
		return prev.AppliedDestination
	}
	if prev.Enabled {
		return prev.target(s.prevFP(prev))
	}
	return ""
}

func (s *Service) prevFP(prev stored) string {
	if prev.KeyFP != "" || prev.KeyEncrypted == "" {
		return prev.KeyFP
	}
	// A key that cannot be fingerprinted counts as no fingerprint: the applied
	// destination then matches nothing and the next turn-on asks for approval.
	if plain, err := s.encryptor.DecryptString(prev.KeyEncrypted); err == nil {
		if fp, ferr := s.fingerprint(keyLabel, plain); ferr == nil {
			return fp
		}
	}
	return ""
}

// ApprovalNeeded reports whether saving in needs a second super admin, and
// the approval target. It does when the result is turned on and its
// destination (provider, base URL, private-network switch, API key, sign-in,
// own certificate authority, extra headers) differs
// from the last one applied while on. Model, allowed models, turning off and
// any change while staying off need none; removing the key of a platform that
// stays on changes its destination and asks. An invalid
// input needs none here: saving refuses it.
func (s *Service) ApprovalNeeded(ctx context.Context, in Input) (string, bool) {
	if s.envLocked {
		return "", false
	}
	pl, err := s.plan(ctx, in)
	if err != nil || !pl.next.Enabled {
		return "", false
	}
	if pl.target == s.appliedTarget(pl.prev) {
		return "", false
	}
	return pl.target, true
}

// privateHint names the switch that a server in one's own network needs.
func privateHint(baseURL string, on bool) string {
	u, err := url.Parse(baseURL)
	if err != nil || on {
		return ""
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" || (ip != nil && ip.IsPrivate()) {
		return `; for a server in your own network, turn on "Allow private addresses"`
	}
	return ""
}

// Test sends one minimal request, whether or not platform AI is on: with the values
// of in, checked like a save and not stored, or with the stored ones (nil). The
// caller checked the actor's role and a confirmation. The provider's answer is not
// returned.
func (s *Service) Test(ctx context.Context, actor *admin.AdminUser, in *Input, ip, userAgent string) (TestAnswer, error) {
	if actor == nil {
		return TestAnswer{}, ErrNoActor
	}
	if s.envLocked {
		return TestAnswer{}, ErrLockedByEnvironment
	}
	if s.tester == nil {
		return TestAnswer{}, ErrNotConfigured
	}
	if !s.mayTest(actor.ID()) {
		return TestAnswer{}, ErrTooManyTests
	}
	tried, saved, err := s.toTest(ctx, in)
	var answer TestAnswer
	if err == nil {
		answer, err = s.runTest(ctx, tried)
	}
	outcome := "ok"
	if failed := (*TestError)(nil); errors.As(err, &failed) {
		outcome = failed.Problem
	} else if err != nil {
		outcome = "not_sent"
	}
	s.recorder.RecordUse(ctx, actor, consolesetting.Change{
		Action: ActionTested, Key: SettingKey, Title: "Platform AI provider",
		Method: http.MethodPost, Path: "/api/v1/admin/settings/ai/test",
		// SECURITY: never the key, a header's value or a certificate.
		Details: map[string]any{"provider": tried.Provider, "model": tried.Model, detailBaseURL: llm.ShownAddress(tried.BaseURL),
			"allow_private": tried.AllowPrivate, "saved_values": saved, "models_only": in != nil && in.ModelsOnly, "result": outcome},
	}, ip, userAgent)
	return answer, err
}

// toTest is the configuration a test uses, and whether it is the stored one. With an
// error it holds what was typed, for the audit row.
func (s *Service) toTest(ctx context.Context, in *Input) (Platform, bool, error) {
	var st stored
	saved := in == nil
	var typedKey, typedHeaders bool
	if saved {
		var err error
		if st, _, err = s.store.Fresh(ctx); err != nil {
			return Platform{}, true, err
		}
	} else {
		// SECURITY: checked as if it were turned on, so a stored key or header never
		// goes to another destination and a missing one is said.
		try := *in
		try.Enabled, try.onlyTested = true, true
		if try.ModelsOnly {
			try.Model, try.AllowedModels = "", nil
		}
		pl, err := s.plan(ctx, try)
		if err != nil {
			typed := Platform{BaseURL: try.BaseURL, AllowPrivate: try.AllowPrivate}
			if slices.Contains(Providers, strings.TrimSpace(try.Provider)) {
				typed.Provider = strings.TrimSpace(try.Provider)
			}
			if refused := (*addressError)(nil); errors.As(err, &refused) {
				err = &TestError{Problem: refused.problem, err: err}
			}
			if errors.Is(err, errIncomplete) {
				err = ErrNotConfigured
			}
			return typed, false, err
		}
		st = pl.next
		typedKey, typedHeaders = pl.keyChanged, in.Headers != nil
		saved = !pl.keyChanged && pl.prev.Model == st.Model && pl.prev.sameDestination(st)
	}
	shown := Platform{Provider: st.Provider, Model: st.Model, BaseURL: st.BaseURL, AllowPrivate: st.AllowPrivate}
	modelsOnly := in != nil && in.ModelsOnly
	if !st.testable() && (!modelsOnly || !st.listable()) {
		return shown, saved, ErrNotConfigured
	}
	p, err := s.open(st)
	if err != nil {
		s.log.Error("the platform AI provider cannot be tested", "error", err)
		return shown, saved, ErrNotConfigured
	}
	// SECURITY: a stored key or header is for the provider it was entered for.
	p.FindFormat = (typedKey || p.APIKey == "") && (typedHeaders || len(p.Headers) == 0)
	p.ModelsOnly = modelsOnly
	return p, saved, nil
}

func (s *Service) runTest(ctx context.Context, p Platform) (TestAnswer, error) {
	cctx, cancel := context.WithTimeout(ctx, llm.CheckTime(p))
	defer cancel()
	answer, err := s.tester(cctx, p)
	if err != nil {
		return TestAnswer{}, &TestError{Problem: llm.Problem(err, p.Provider, p.BaseURL), Models: answer.Models, Format: answer.Format, err: err}
	}
	return answer, nil
}

// mayTest spends one test of an administrator: a burst of 3, then one every 5
// seconds, as for an organization's connection.
func (s *Service) mayTest(actor shared.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.tests[actor]
	if !ok {
		if len(s.tests) > 1000 {
			clear(s.tests)
		}
		l = rate.NewLimiter(rate.Every(5*time.Second), 3)
		s.tests[actor] = l
	}
	return l.Allow()
}

// addressError is a base URL that a save refuses for what it points at.
type addressError struct {
	problem string // a name of llm.Problem
	err     error
}

func (e *addressError) Error() string { return e.err.Error() }
func (e *addressError) Unwrap() error { return e.err }

// TestError is a connection that does not work. The error itself is for the log only.
type TestError struct {
	Problem string   // a name of llm.Problem
	Models  []string // what the server has, when it lacks the model
	Format  string   // the provider kind that answers, when the chosen one does not
	err     error
}

func (e *TestError) Error() string { return e.err.Error() }
func (e *TestError) Unwrap() error { return e.err }

// maxPerMinute bounds requests a minute.
const maxPerMinute = 6000

// checkConnection validates the sign-in, the limits and the certificate
// authorities of a change.
func checkConnection(in *Input) error {
	signIn, err := llm.ValidateSignIn(in.SignIn)
	if err != nil {
		return fmt.Errorf("%w: the sign-in: %s", ErrInvalid, strings.TrimPrefix(err.Error(), llm.ErrInvalidProvider.Error()+": "))
	}
	in.SignIn = signIn
	for _, n := range []int{in.PerMinute, in.TenantPerMinute} {
		if n < 0 || n > maxPerMinute {
			return fmt.Errorf("%w: requests a minute must be from 1 to %d", ErrInvalid, maxPerMinute)
		}
	}
	if in.PerMinute > 0 && in.TenantPerMinute > in.PerMinute {
		return fmt.Errorf("%w: one organization cannot have more requests a minute than all together", ErrInvalid)
	}
	if t := time.Duration(in.AnswerSeconds) * time.Second; t != 0 && (t < llm.MinAnswerTime || t > llm.MaxAnswerTime) {
		return fmt.Errorf("%w: the time for an answer must be from %d to %d seconds", ErrInvalid, int(llm.MinAnswerTime.Seconds()), int(llm.MaxAnswerTime.Seconds()))
	}
	if in.CAPEM != "" {
		if _, _, err := llm.ParseAuthorities(in.CAPEM); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), llm.ErrInvalidProvider.Error()+": "))
		}
	}
	return nil
}

// cleanModels trims, validates and de-duplicates the model allow-list.
func cleanModels(in []string) ([]string, error) {
	if len(in) > maxAllowedModels {
		return nil, fmt.Errorf("%w: at most %d allowed models", ErrInvalid, maxAllowedModels)
	}
	out := make([]string, 0, len(in))
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" || slices.Contains(out, m) {
			continue
		}
		if !validModel(m) {
			return nil, fmt.Errorf("%w: an allowed model name has an unexpected shape", ErrInvalid)
		}
		out = append(out, m)
	}
	return out, nil
}

// OrgPolicy is the platform policy on organizations' own AI providers.
type OrgPolicy struct {
	// AllowOwnProvider: organizations may use their own provider and key.
	AllowOwnProvider bool
	Version          int
	UpdatedAt        time.Time
	UpdatedBy        *shared.ID
}

// GetOrgPolicy returns the policy (allowed by default).
func (s *Service) GetOrgPolicy(ctx context.Context) (OrgPolicy, error) {
	p, m, err := s.policy.Get(ctx)
	if err != nil {
		return OrgPolicy{}, err
	}
	return OrgPolicy{AllowOwnProvider: p.AllowOwnProvider == nil || *p.AllowOwnProvider,
		Version: m.Version, UpdatedAt: m.UpdatedAt, UpdatedBy: m.UpdatedBy}, nil
}

// OrgProviderAllowed reports whether organizations may use their own
// provider. An unreadable policy refuses (fail closed); the organization's own
// key is not used until the platform can say it is allowed.
func (s *Service) OrgProviderAllowed(ctx context.Context) bool {
	p, err := s.GetOrgPolicy(ctx)
	if err != nil {
		s.log.Warn("AI organization policy unreadable; own providers refused", "error", err)
		return false
	}
	return p.AllowOwnProvider
}

// ChangeOrgPolicy changes the policy. The caller checked the actor's role and a
// fresh confirmation. Turning it off stops every organization's own provider
// at its next call, without a fall back to the platform key.
func (s *Service) ChangeOrgPolicy(ctx context.Context, actor *admin.AdminUser, allow bool, reason string, expectedVersion int, ip, userAgent string) (OrgPolicy, error) {
	if actor == nil {
		return OrgPolicy{}, ErrNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return OrgPolicy{}, err
	}
	prev, _, err := s.policy.Fresh(ctx)
	if err != nil {
		return OrgPolicy{}, err
	}
	was := prev.AllowOwnProvider == nil || *prev.AllowOwnProvider
	if _, err := s.policy.Put(ctx, orgPolicy{AllowOwnProvider: &allow}, expectedVersion, actor.ID()); err != nil {
		return OrgPolicy{}, err
	}
	s.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionOrgPolicyChanged, Key: OrgPolicyKey, Title: "Organizations' own AI providers",
		Method: http.MethodPut, Path: "/api/v1/admin/settings/ai/org-policy", Reason: reason,
		Details:  map[string]any{"previous_allow_own_provider": was, "allow_own_provider": allow},
		Critical: true, Notify: true,
	}, ip, userAgent)
	return s.GetOrgPolicy(ctx)
}
