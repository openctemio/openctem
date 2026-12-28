package assistant

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/aiaccess"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Limits of one question.
const (
	// MaxQuestionRunes bounds a question.
	MaxQuestionRunes = 4000
	maxAnswerRunes   = 12000
	// maxToolCalls is how many tools one answer may call.
	maxToolCalls = 6
	// maxBadTurns is how many malformed replies end the run.
	maxBadTurns = 2
	// maxCallTokens is the most one model call is sent.
	maxCallTokens = 24000
	// maxRunTokens is the most one question may use in all.
	maxRunTokens = 120000
	// answerTokens is the most one reply may hold.
	answerTokens = 2000
	callTimeout  = 60 * time.Second
	// RunTimeout is the longest a question may run, unless the AI connection has
	// a longer time for one answer: then a question may take two of those.
	RunTimeout = 120 * time.Second
	// MaxRunTimeout is the longest with the longest time a connection may have.
	MaxRunTimeout = 2 * (llm.MaxAnswerTime + answerRoom)
	// answerRoom is the time around an answer: the way there and back.
	answerRoom = 5 * time.Second
	// historyMessages is how many earlier messages the model is given.
	historyMessages = 12
	historyRunes    = 2000
	// maxPromptBytes bounds the kept masked prompt.
	maxPromptBytes = 128 * 1024
	// cancelPoll is how often a run looks for a cancel sent elsewhere.
	cancelPoll = time.Second
	// maxRunsPerPerson and maxRuns bound the answers open at once on this
	// instance: an open answer holds a connection and a request slot.
	maxRunsPerPerson = 3
	maxRuns          = 100
	// runGrace frees a conversation whose instance died mid-answer, this long
	// after the longest it could have run.
	runGrace = 30 * time.Second
)

// Reasons a question is refused before anything is read or sent.
var (
	ErrOff       = errors.New("assistant: turned off for the organization")
	ErrAIOff     = errors.New("assistant: AI is off for the organization")
	ErrNoModel   = errors.New("assistant: no AI model is set up")
	ErrNoAccess  = errors.New("assistant: the person is not on the list of who can use AI")
	ErrBudget    = errors.New("assistant: the organization's monthly AI budget is used up")
	ErrRunning   = errors.New("assistant: an answer is already being written in this conversation")
	ErrBusy      = errors.New("assistant: too many answers are being written")
	ErrStoreDown = errors.New("assistant: the question limit could not be checked")
)

// LimitError is a person over their question limit.
type LimitError struct{ RetryAfter time.Duration }

func (e *LimitError) Error() string { return "assistant: question limit reached" }

// SettingsReader reads the organization's assistant settings.
type SettingsReader interface {
	Assistant(ctx context.Context, tenantID string) (assistantdom.Settings, error)
}

// AIConfigReader says whether the organization's AI can run and why not
// (*aitriage.AITriageService).
type AIConfigReader interface {
	GetAIConfig(ctx context.Context, tenantID string) (*aitriage.AIConfigInfo, error)
}

// ProviderSource builds the organization's AI provider from its settings.
// own reports the organization's own provider rather than the platform's.
type ProviderSource interface {
	AssistantProvider(ctx context.Context, tenantID string) (p llm.Provider, own bool, err error)
}

// MaskerSource builds the masker of one run under the organization's masking
// policy, with its own name seeded.
type MaskerSource interface {
	RunMasker(ctx context.Context, tenantID shared.ID) (*aimask.Masker, error)
}

// Budget is the organization's monthly token budget (*aitriage.BudgetService).
type Budget interface {
	Check(ctx context.Context, tenantID shared.ID, estimatedTokens int, asked bool) error
	Record(ctx context.Context, tenantID shared.ID, tokens int) error
}

// Access is the list of who can use AI (*aiaccess.Service).
type Access interface {
	Require(ctx context.Context, tenant, person shared.ID, need aiaccessdom.Level) error
}

// RunStore counts questions and tracks running answers across instances.
type RunStore interface {
	// Take counts question id of the person against both limits (0 =
	// unlimited). Not allowed: nothing is counted and retry says when to ask
	// again.
	Take(ctx context.Context, tenantID, userID, id string, hourly, daily int) (ok bool, retry time.Duration, err error)
	// GiveBack uncounts question id: the AI provider failed it.
	GiveBack(ctx context.Context, tenantID, userID, id string) error
	// Start claims the conversation for runID; false when another run holds it.
	Start(ctx context.Context, conversationID, runID string, ttl time.Duration) (bool, error)
	// Cancel asks the conversation's running answer to stop.
	Cancel(ctx context.Context, conversationID string, ttl time.Duration) error
	// Canceled reports whether runID was asked to stop.
	Canceled(ctx context.Context, conversationID, runID string) (bool, error)
	// End releases the claim of runID.
	End(ctx context.Context, conversationID, runID string) error
}

// Deps are what the answer service needs.
type Deps struct {
	Repo      assistantdom.Repository
	Settings  SettingsReader
	Config    AIConfigReader
	Access    Access
	Providers ProviderSource
	Maskers   MaskerSource
	Budget    Budget
	Runs      RunStore
	Help      *HelpIndex
	Product   string
	Audit     Auditor
	Log       *logger.Logger
}

// Service answers questions. It never reads the organization's data itself:
// every read goes through the Session of the person who asked.
type Service struct {
	d   Deps
	now func() time.Time
	// runTimeout is RunTimeout; tests shorten it.
	runTimeout time.Duration
	// callTimeout bounds one model call; tests shorten it too.
	callTimeout time.Duration

	mu    sync.Mutex
	open  map[string]int
	total int
}

// NewService creates the answer service.
func NewService(d Deps) *Service {
	if d.Log == nil {
		d.Log = logger.NewNop()
	}
	d.Log = d.Log.With("service", "assistant")
	return &Service{d: d, now: time.Now, runTimeout: RunTimeout, callTimeout: callTimeout, open: map[string]int{}}
}

// Status says whether the person can ask, and why not.
type Status struct {
	Enabled bool
	// Reason is empty when enabled: assistant_off, ai_off, no_model,
	// no_ai_access, budget.
	Reason string
	// ResetsAt is when the used up budget starts again (reason budget).
	ResetsAt *time.Time
	// Declined: an administrator saved the assistant as off, so setting it up
	// is not offered again.
	Declined bool
}

// Reasons of a status.
const (
	ReasonOff      = "assistant_off"
	ReasonAIOff    = "ai_off"
	ReasonNoModel  = "no_model"
	ReasonNoAccess = "no_ai_access"
	ReasonBudget   = "budget"
)

// Status reports whether the assistant can answer the person.
func (s *Service) Status(ctx context.Context, c Caller) (Status, error) {
	tenantID := c.TenantID
	_, err := s.ready(ctx, c)
	switch {
	case err == nil:
		return Status{Enabled: true}, nil
	case errors.Is(err, ErrOff):
		return s.declined(ctx, tenantID, Status{Reason: ReasonOff})
	case errors.Is(err, ErrAIOff):
		return s.declined(ctx, tenantID, Status{Reason: ReasonAIOff})
	case errors.Is(err, ErrNoModel):
		return Status{Reason: ReasonNoModel}, nil
	case errors.Is(err, ErrNoAccess):
		return Status{Reason: ReasonNoAccess}, nil
	case errors.Is(err, ErrBudget):
		st := Status{Reason: ReasonBudget}
		if cfg, cerr := s.d.Config.GetAIConfig(ctx, tenantID); cerr == nil {
			st.ResetsAt = cfg.BudgetResetsAt
		}
		return st, nil
	}
	return Status{}, err
}

// declined says whether an administrator chose off, or nobody chose yet.
func (s *Service) declined(ctx context.Context, tenantID string, st Status) (Status, error) {
	set, err := s.d.Settings.Assistant(ctx, tenantID)
	if err != nil {
		return Status{}, err
	}
	st.Declined = !set.Enabled && set.UpdatedAt != nil
	return st, nil
}

// allowed refuses who is not on the list of who can use AI now (ErrNoAccess).
// SECURITY: a list that is not there or cannot be read refuses as well.
func (s *Service) allowed(ctx context.Context, c Caller) error {
	if s.d.Access == nil {
		return errNoList
	}
	tenant, person, err := c.ids()
	if err != nil {
		return err
	}
	err = s.d.Access.Require(ctx, tenant, person, aiaccessdom.Use)
	if errors.Is(err, aiaccess.ErrRequired) {
		return ErrNoAccess
	}
	return err
}

var errNoList = errors.New("assistant: the list of who can use AI is not available")

// ready reads the settings and refuses when the assistant cannot answer the
// person.
func (s *Service) ready(ctx context.Context, c Caller) (assistantdom.Settings, error) {
	tenantID := c.TenantID
	cfg, err := s.d.Config.GetAIConfig(ctx, tenantID)
	if err != nil {
		return assistantdom.Settings{}, err
	}
	if cfg.Reason == aitriage.ConfigReasonNotEnabled {
		return assistantdom.Settings{}, ErrAIOff
	}
	set, err := s.d.Settings.Assistant(ctx, tenantID)
	if err != nil {
		return assistantdom.Settings{}, err
	}
	if !set.Enabled {
		return assistantdom.Settings{}, ErrOff
	}
	if cfg.Reason != "" && cfg.Reason != aitriage.ConfigReasonBudgetExhausted {
		return assistantdom.Settings{}, ErrNoModel
	}
	if err := s.allowed(ctx, c); err != nil {
		return assistantdom.Settings{}, err
	}
	if cfg.Reason != "" {
		return assistantdom.Settings{}, ErrBudget
	}
	return set, nil
}

// ceiling is the most sensitive class this run may send. Restricted data goes
// only to the organization's own provider, whatever was stored: the
// organization may have changed provider since it chose the ceiling.
func ceiling(set assistantdom.Settings, own bool) aipolicy.Class {
	c, err := aipolicy.ParseClass(string(set.Ceiling))
	if err != nil {
		return aipolicy.ClassPublic
	}
	if c == aipolicy.ClassRestricted && !own {
		return aipolicy.ClassInternal
	}
	return c
}

// Page is what the person has open: its type and id, never its content.
type Page struct {
	Type string
	ID   string
	// Filter is the open findings list's filter, checked by the list's parser and
	// without any text the person typed ("severity=critical,high; state=open").
	Filter string
}

// pageTypes are the pages that hold one record.
var pageTypes = map[string]bool{
	RefFinding: true, RefAsset: true, RefCampaign: true, RefVulnerability: true, RefScan: true, RefSensor: true,
}

func (p Page) text() (string, error) {
	if p.Type == "" {
		if p.Filter != "" {
			page := "the findings list, filtered by " + p.Filter
			if utf8.RuneCountInString(page) > assistantdom.MaxPageRunes {
				return "", fmt.Errorf("%w: the page's filter is too long", shared.ErrValidation)
			}
			return page, nil
		}
		return "", nil
	}
	if !pageTypes[p.Type] || !validRef(Ref{Type: p.Type, ID: p.ID}) {
		return "", fmt.Errorf("%w: unknown page", shared.ErrValidation)
	}
	return p.Type + " " + p.ID, nil
}

// StartConversation creates an empty conversation of the caller. It shows in
// the list once it has a question.
func (s *Service) StartConversation(ctx context.Context, c Caller, question string) (*assistantdom.Conversation, error) {
	tid, uid, err := c.ids()
	if err != nil {
		return nil, err
	}
	question, err = cleanQuestion(question)
	if err != nil {
		return nil, err
	}
	if _, err := s.ready(ctx, c); err != nil {
		return nil, err
	}
	now := s.now().UTC()
	conv := &assistantdom.Conversation{
		ID: shared.NewID(), TenantID: tid, UserID: uid, Title: assistantdom.CleanTitle(question),
		CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(emptyRetention),
	}
	if err := s.d.Repo.CreateConversation(ctx, conv); err != nil {
		return nil, err
	}
	return conv, nil
}

// emptyRetention is how long a conversation without a question is kept; the
// first question gives it the organization's retention.
const emptyRetention = time.Hour

func expiry(now time.Time, set assistantdom.Settings) time.Time {
	return now.AddDate(0, 0, set.RetentionDays)
}

func cleanQuestion(q string) (string, error) {
	q = strings.TrimSpace(strings.ToValidUTF8(q, ""))
	if q == "" {
		return "", fmt.Errorf("%w: a question is required", shared.ErrValidation)
	}
	if utf8.RuneCountInString(q) > MaxQuestionRunes {
		return "", fmt.Errorf("%w: a question is at most %d characters", shared.ErrValidation, MaxQuestionRunes)
	}
	// A secret somebody pastes is masked here, before the question is stored,
	// used as the title or sent.
	return safetext.RedactSecrets(q), nil
}

// Cancel asks the running answer of the caller's conversation to stop. It is
// for another tab or device; the asking tab simply closes its request.
func (s *Service) Cancel(ctx context.Context, c Caller, id string) error {
	conv, err := s.conversation(ctx, c, id)
	if err != nil {
		return err
	}
	return s.d.Runs.Cancel(ctx, conv.ID.String(), MaxRunTimeout+runGrace)
}

// conversation loads the caller's own conversation; anyone else's is not found.
func (s *Service) conversation(ctx context.Context, c Caller, id string) (*assistantdom.Conversation, error) {
	tid, uid, err := c.ids()
	if err != nil {
		return nil, err
	}
	cid, err := shared.IDFromString(id)
	if err != nil {
		return nil, assistantdom.ErrNotFound
	}
	return s.d.Repo.GetConversation(ctx, tid, uid, cid)
}

// claimSlot takes one of this instance's open answers for the person.
func (s *Service) claimSlot(c Caller) (release func(), ok bool) {
	key := c.TenantID + "/" + c.UserID
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= maxRuns || s.open[key] >= maxRunsPerPerson {
		return nil, false
	}
	s.total++
	s.open[key]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.total--
		if s.open[key]--; s.open[key] <= 0 {
			delete(s.open, key)
		}
	}, true
}
