package aianalysis

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/aisecond"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/analyze"
)

// The built-in executor runs single-shot kinds (one model call, no tools) in
// the API process, through the same contract as an AI agent worker. It acts as
// an AI agent: the model's output becomes the finding commands a person
// would call (comment, status, severity, false-positive request), with the
// AI agent as the actor, after its effective permissions and data scope are
// checked. Multi-step kinds never run here.

// Fixed run error codes (never provider or model text).
const (
	RunErrPolicyRestricted = "policy_restricted"
	RunErrNothingToSend    = "nothing_to_send"
	RunErrNotConfigured    = "not_configured"
	// RunErrUseCaseOff: the organization turned the run's use case off
	// (docs/architecture/ai-use-cases.md).
	RunErrUseCaseOff      = "use_case_off"
	RunErrBudgetExhausted = "budget_exhausted"
	// RunErrOwnLimit: the organization's own monthly stop for its own key or
	// its own AI workers.
	RunErrOwnLimit = "own_limit_reached"
	// RunErrBudgetUnread: nobody asked for the run and the token counter could
	// not be read.
	RunErrBudgetUnread  = "budget_unavailable"
	RunErrProvider      = "provider_error"
	RunErrInvalidOutput = "invalid_output"
	RunErrInternal      = "internal_error"
	// RunErrAsker: the person who asked lost a right the run needs.
	RunErrAsker = "requester_not_allowed"
	// RunErrAskerUnread: whether they still have it could not be read.
	RunErrAskerUnread = "rights_not_checked"
	// RunErrRefused: the model or its provider declined the content.
	RunErrRefused = "model_refused"
	// RunErrAnswerCut: the answer stopped at the token limit; nothing is applied.
	RunErrAnswerCut = "answer_cut"
	// RunErrBusy: no place at the model came free, or it was away.
	RunErrBusy = "provider_busy"
	// RunErrPaused: an administrator paused the AI work.
	RunErrPaused = "ai_paused"
	// The provider does not have the model: the organization's or the platform's.
	RunErrModel         = "model_not_available"
	RunErrPlatformModel = "platform_model_not_available"
)

// Errors of Analyze.
var (
	ErrKindNotBuiltin = fmt.Errorf("%w: this kind does not run on the built-in executor", shared.ErrValidation)
	// ErrRunRefused: the run was recorded as refused or failed; the run id
	// in the returned detail says why (error_code).
	ErrRunRefused = errors.New("ai_run_refused")
)

// ProviderFactory builds the model provider of an organization (*llm.Factory).
type ProviderFactory interface {
	CreateProviderForTenant(tenantID string, aiSettings tenant.AISettings) (llm.Provider, error)
}

// FindingReader reads a finding of the tenant.
type FindingReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error)
}

// FindingCommands are the finding commands an AI agent calls, as itself
// (finding.AIAgentCommands). A change that lowers risk becomes a request.
type FindingCommands interface {
	Comment(ctx context.Context, tenantID, findingID, actorID shared.ID, text string) error
	SetStatus(ctx context.Context, tenantID, findingID, actorID shared.ID, status string) error
	// ChangeSeverity reports whether the change became a request.
	ChangeSeverity(ctx context.Context, tenantID, findingID, actorID shared.ID, severity, reason string) (bool, error)
	RequestFalsePositive(ctx context.Context, tenantID, findingID, actorID shared.ID, justification string) error
}

// BundleInputs assembles a bundle input under the organization's masking
// policy (tenantai.MaskingService).
type BundleInputs interface {
	BundleInput(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, runKey []byte) (aibundle.Input, error)
	// InternetReach says whether the finding can be reached from the internet now.
	InternetReach(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) (vulnerability.InternetReach, error)
}

// BundleBuilder builds the masked context bundle (aibundle.Builder); it runs
// the organization's AI egress policy first.
type BundleBuilder interface {
	Build(ctx context.Context, in aibundle.Input) (*aibundle.Bundle, error)
}

// MaskMaps keeps a run's placeholder map on the platform (aimaskmap.Store).
type MaskMaps interface {
	Save(ctx context.Context, tenantID, runID shared.ID, runKey []byte, snap aimask.Snapshot) error
	Load(ctx context.Context, tenantID, runID shared.ID) ([]byte, aimask.Snapshot, error)
}

// UseCaseSettings reads an organization's setting of one AI use case
// for the connection its data goes to (tenantai.Service): mode, data class ceiling,
// minimum confidence.
type UseCaseSettings interface {
	UseCaseSetting(ctx context.Context, tenantID shared.ID, uc aidom.UseCase, conn tenant.AIConnection) (aidom.UseCaseSetting, error)
}

// TokenBudget is the organization's monthly AI token budget.
type TokenBudget interface {
	Check(ctx context.Context, tenantID shared.ID, payer tenant.AIPayer, estimatedTokens int, asked bool) error
	Record(ctx context.Context, tenantID shared.ID, payer tenant.AIPayer, tokens int) error
}

// AutonomyGate is the organization's switch and limits on changes AI agents
// make without a person (tenantai.Service). It is asked right before such a
// change; false holds the change as a suggestion with the reason.
type AutonomyGate interface {
	AllowAutomaticChange(ctx context.Context, tenantID shared.ID) (bool, string)
}

// ExecutorConfig bounds the model call.
type ExecutorConfig struct {
	MaxTokens   int
	Temperature float64
	Timeout     time.Duration
}

// BuiltinExecutor runs single-shot kinds in the API process.
type BuiltinExecutor struct {
	svc      *Service
	findings FindingReader
	commands FindingCommands
	settings tenant.AISettingsRepository
	llm      ProviderFactory
	inputs   BundleInputs
	bundles  BundleBuilder
	maps     MaskMaps
	budget   TokenBudget
	// knowledge retrieves the organization's knowledge (nil: none).
	knowledge KnowledgeSource
	// useCases is the organization's per-use-case settings (nil: every use
	// case at its default, suggest).
	useCases UseCaseSettings
	// ownProviderAllowed is the platform policy on organizations' own
	// providers (nil: allowed).
	ownProviderAllowed func(context.Context) bool
	// worker sends the runs of AI agents that run on the organization's
	// AI workers (nil: such runs are refused).
	worker *WorkerExecutor
	// autonomy caps and pauses changes without a person (nil: every such
	// change is held, fail closed).
	autonomy AutonomyGate
	cfg      ExecutorConfig
	logger   *logger.Logger
	now      func() time.Time
}

// NewBuiltinExecutor builds the executor; SetAgents wires the AI agent
// service before it runs.
func NewBuiltinExecutor(findings FindingReader, commands FindingCommands, settings tenant.AISettingsRepository, llmFactory ProviderFactory,
	inputs BundleInputs, bundles BundleBuilder, maps MaskMaps, cfg ExecutorConfig, log *logger.Logger) *BuiltinExecutor {
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 2000
	}
	if cfg.Temperature <= 0 {
		cfg.Temperature = 0.1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 150 * time.Second // an own server gets 120 seconds
	}
	return &BuiltinExecutor{findings: findings, commands: commands, settings: settings, llm: llmFactory, inputs: inputs,
		bundles: bundles, maps: maps, cfg: cfg,
		logger: log.With("component", "ai_builtin_executor"), now: time.Now}
}

// SetAutonomy wires the organization's switch and limits on changes
// without a person.
func (e *BuiltinExecutor) SetAutonomy(g AutonomyGate) { e.autonomy = g }

// SetAgents wires the AI agent service (principals and the run ledger).
func (e *BuiltinExecutor) SetAIAgents(svc *Service) { e.svc = svc }

// SetBudget wires the token budget (nil: no budget check).
func (e *BuiltinExecutor) SetBudget(b TokenBudget) { e.budget = b }

// SetUseCases wires the per-use-case settings.
func (e *BuiltinExecutor) SetUseCases(u UseCaseSettings) { e.useCases = u }

// useCase reads the run's use case setting; without a source every use case
// is at its default (suggest: nothing applies on its own).
func (e *BuiltinExecutor) useCase(ctx context.Context, tenantID shared.ID, uc aidom.UseCase, conn tenant.AIConnection) (aidom.UseCaseSetting, error) {
	if e.useCases == nil {
		return aidom.DefaultUseCaseSetting(), nil
	}
	return e.useCases.UseCaseSetting(ctx, tenantID, uc, conn)
}

// SetOwnProviderPolicy wires the platform policy on organizations' own providers.
func (e *BuiltinExecutor) SetOwnProviderPolicy(allowed func(context.Context) bool) {
	e.ownProviderAllowed = allowed
}

// AnalyzeRequest asks for one single-shot analysis of a finding by an
// AI agent (AgentID; nil: the first active AI agent that may read the
// finding).
type AnalyzeRequest struct {
	TenantID    shared.ID
	FindingID   shared.ID
	Kind        string
	AIAgentID   *shared.ID
	TriggeredBy *shared.ID
	Trigger     aidom.Trigger
}

// ActionOutcome is what became of one item of model output.
type ActionOutcome string

const (
	// ActionApplied: the AI agent changed the finding through the command.
	ActionApplied ActionOutcome = "applied"
	// ActionRequested: the change became a request a person decides.
	ActionRequested ActionOutcome = "requested"
	// ActionCommented: the AI agent wrote a comment (analysis, plan, or a
	// change it may not make itself).
	ActionCommented ActionOutcome = "commented"
	// ActionSkipped: nothing was done.
	ActionSkipped ActionOutcome = "skipped"
)

// Action is one item of model output and what the AI agent did with it.
type Action struct {
	Kind    string        `json:"kind"`
	Outcome ActionOutcome `json:"outcome"`
	Reason  string        `json:"reason,omitempty"`
}

// RunDetail is a run and the AI agent's actions.
type RunDetail struct {
	Run     *aidom.Run
	Actions []Action
}

// askerOf is the person a run was asked for by, nil for one nobody asked for.
// A run on demand without a person (the account is gone) is refused: it must
// not go on with the rights of the accountable people.
func askerOf(trigger aidom.Trigger, by *shared.ID) (*shared.ID, error) {
	if by != nil && !by.IsZero() {
		return by, nil
	}
	if trigger.PersonWaits() {
		return nil, &askerError{cause: aidom.ErrNotAllowed}
	}
	return nil, nil
}

// principal resolves the AI agent (nil: the first one that may read the
// finding) for a run and checks what every run needs: it may read the finding,
// and a person who asked may comment, because the result is written there.
func (e *BuiltinExecutor) principal(ctx context.Context, tenantID shared.ID, aiAgentID *shared.ID, findingID shared.ID,
	trigger aidom.Trigger, by *shared.ID,
) (*Principal, error) {
	asker, err := askerOf(trigger, by)
	if err != nil {
		return nil, err
	}
	var p *Principal
	if aiAgentID != nil {
		p, err = e.svc.Principal(ctx, tenantID, *aiAgentID, asker)
	} else {
		p, err = e.svc.DefaultAIAgent(ctx, tenantID, findingID, asker)
	}
	if err != nil {
		return nil, err
	}
	need := []string{"findings:read"}
	if asker != nil {
		need = append(need, "findings:comment")
	}
	for _, perm := range need {
		if err := p.Require(perm); err != nil {
			if asker != nil {
				err = &askerError{cause: err}
			}
			return nil, err
		}
	}
	if err := p.AssertFinding(ctx, findingID); err != nil {
		return nil, err
	}
	return p, nil
}

// principalNow resolves a run's AI agent again right before its answer is
// applied: the model took its time, a worker minutes. The code says why nothing
// applies: the person who asked, or the AI agent.
func (e *BuiltinExecutor) principalNow(ctx context.Context, run *aidom.Run) (*Principal, string) {
	if run.AIAgentID == nil {
		return nil, aidom.ErrorAIAgentUnavailable
	}
	p, err := e.principal(ctx, run.TenantID, run.AIAgentID, run.SubjectID, run.Trigger, run.TriggeredBy)
	var unread *askerUnreadError
	switch {
	case errors.Is(err, ErrAsker):
		return nil, RunErrAsker
	case errors.As(err, &unread):
		e.logger.Error("rights of the person who asked not read", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return nil, RunErrAskerUnread
	case err != nil:
		return nil, aidom.ErrorAIAgentUnavailable
	}
	return p, ""
}

// readyToApply reads again, right before a run's answer is applied, everything
// that may have changed while the model or a worker was busy: the organization's
// AI switch, the use case, the AI agent and the person who asked. The error is
// the run's: something was switched off or taken away, or could not be read.
// The AI agent comes last, so a pause of it is seen as late as possible.
func (e *BuiltinExecutor) readyToApply(ctx context.Context, run *aidom.Run) (*Principal, aidom.UseCaseSetting, *runError) {
	var none aidom.UseCaseSetting
	unread := func(what string, err error) *runError {
		e.logger.Error(what+" not read before the answer is applied", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return &runError{code: RunErrInternal, status: aidom.RunFailed}
	}
	settings, err := e.settings.Get(ctx, run.TenantID, tenant.AISettings{})
	if err != nil {
		return nil, none, unread("AI settings", err)
	}
	if settings.EffectiveMode() == tenant.AIModeDisabled {
		return nil, none, &runError{code: RunErrNotConfigured, status: aidom.RunRefused}
	}
	uc, err := e.useCase(ctx, run.TenantID, run.UseCase, settings.Connection())
	if err != nil {
		return nil, none, unread("AI use case", err)
	}
	if uc.Mode == aidom.UseCaseOff {
		return nil, none, &runError{code: RunErrUseCaseOff, status: aidom.RunRefused}
	}
	p, code := e.principalNow(ctx, run)
	if code != "" {
		return nil, none, &runError{code: code, status: aidom.RunRefused}
	}
	return p, uc, nil
}

// Analyze runs one single-shot kind on a finding as an AI agent. A run a person
// asked for is bounded by that person's rights and the AI agent's own.
func (e *BuiltinExecutor) Analyze(ctx context.Context, req AnalyzeRequest) (*RunDetail, error) {
	if e.svc == nil {
		return nil, fmt.Errorf("%w: AI agents are not available", shared.ErrConflict)
	}
	kind, ok := analyze.LookupKind(req.Kind)
	if !ok || !kind.SingleShot {
		return nil, ErrKindNotBuiltin
	}
	useCase, err := aidom.ParseUseCase(kind.UseCase)
	if err != nil {
		return nil, err
	}
	tpl, err := TemplateFor(kind.Name)
	if err != nil {
		return nil, err
	}
	// The finding is read before a run is recorded: another tenant's id is
	// not found and leaves no trace in this tenant's runs.
	finding, err := e.findings.GetByID(ctx, req.TenantID, req.FindingID)
	if err != nil {
		return nil, err
	}
	if _, err := aidom.ParseTrigger(string(req.Trigger)); err != nil {
		return nil, err // who starts a run says how: limits depend on it
	}
	p, err := e.principal(ctx, req.TenantID, req.AIAgentID, req.FindingID, req.Trigger, req.TriggeredBy)
	if err != nil {
		return nil, err
	}
	switch p.AIAgent.Executor {
	case aidom.ExecutorBuiltin:
	case aidom.ExecutorTenantWorker:
		// Runs on the organization's AI workers: the same checks, then an
		// analysis job (worker.go).
		if e.worker == nil {
			return nil, ErrNoWorkerExecutor
		}
		return e.worker.dispatch(ctx, p, req, finding, kind, tpl, useCase)
	default:
		return nil, ErrKindNotBuiltin
	}
	// From here on the run does not depend on who waits for it: a question is paid
	// for once it is sent, so its answer is used, counted and recorded also when
	// the person has left. Rights are read again before anything is applied.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), aidom.RunDeadline)
	defer cancel()
	run, err := e.svc.StartRun(ctx, StartRunInput{
		Principal: p, UseCase: useCase, Kind: kind.Name, SubjectType: aidom.SubjectFinding, SubjectID: req.FindingID,
		Executor: aidom.ExecutorBuiltin, DataClass: p.AIAgent.DataClassCeiling, Trigger: req.Trigger, TriggeredBy: req.TriggeredBy,
	})
	if err != nil {
		return nil, err
	}
	run.PromptTemplateID, run.PromptTemplateDigest, run.OutputSchema = tpl.ID, tpl.Digest, kind.OutputSchema
	actions, err := e.execute(ctx, p, run, finding, kind, tpl)
	if err != nil {
		e.finish(ctx, run, aidom.RunFailed, err)
		return &RunDetail{Run: run, Actions: actions}, ErrRunRefused
	}
	return &RunDetail{Run: run, Actions: actions}, nil
}

// runError carries a fixed run error code and the status it ends in.
type runError struct {
	code   string
	status aidom.RunStatus
}

func (e *runError) Error() string { return e.code }

func refused(code string) error { return &runError{code: code, status: aidom.RunRefused} }
func failed(code string) error  { return &runError{code: code, status: aidom.RunFailed} }

func (e *BuiltinExecutor) finish(ctx context.Context, run *aidom.Run, status aidom.RunStatus, err error) {
	var re *runError
	switch {
	case errors.As(err, &re):
		run.Status, run.ErrorCode = re.status, re.code
	case err != nil:
		run.Status, run.ErrorCode = aidom.RunFailed, RunErrInternal
		e.logger.Error("AI run failed", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
	default:
		run.Status = status
	}
	done := e.now()
	run.CompletedAt = &done
	if run.StartedAt != nil {
		d := int(done.Sub(*run.StartedAt).Milliseconds())
		run.DurationMS = &d
	}
	// The run row is the audit trail of the attempt: record the outcome even
	// when the request was canceled.
	if uerr := e.svc.FinishRun(context.WithoutCancel(ctx), run); uerr != nil {
		e.logger.Error("failed to record the AI run outcome", "run_id", run.ID.String(), "error", logger.SanitizeError(uerr))
	}
}

// prepared is what prepare built for one run: the organization's AI
// settings, the masked bundle (its mapping already saved on the platform) and
// the knowledge it retrieved.
type prepared struct {
	payer    tenant.AIPayer
	settings tenant.AISettings
	bundle   *aibundle.Bundle
	ret      *retrieval
	// ceiling is the data class that may be sent.
	ceiling aipolicy.Class
}

// execute runs a prepared single-shot kind: prepare, the model call in the
// API process, then apply.
func (e *BuiltinExecutor) execute(ctx context.Context, p *Principal, run *aidom.Run, finding *vulnerability.Finding, kind analyze.Kind, tpl PromptTemplate) ([]Action, error) {
	prep, err := e.prepare(ctx, p, run, finding, tpl, aidom.ExecutorBuiltin, nil)
	if err != nil {
		return nil, err
	}
	bundle := prep.bundle
	provider, err := e.llm.CreateProviderForTenant(run.TenantID.String(), prep.settings)
	if errors.Is(err, llm.ErrConnectionChanged) {
		return nil, failed(RunErrProvider) // nothing was sent; another run reads the new settings
	}
	if err != nil {
		return nil, refused(RunErrNotConfigured)
	}
	run.Provider, run.Model = provider.Name(), provider.Model()
	callCtx, limit := e.asking(ctx, run.Trigger, provider)
	callCtx, cancel := context.WithTimeout(callCtx, limit)
	defer cancel()
	resp, err := provider.Complete(callCtx, llm.CompletionRequest{
		SystemPrompt: tpl.Text, UserPrompt: bundle.Text, MaxTokens: e.cfg.MaxTokens,
		Temperature: e.cfg.Temperature, JSONMode: true,
	})
	e.spend(ctx, run, prep.payer, resp)
	if code := noAnswer(resp, err, prep.settings.Mode); code != "" {
		e.logger.Warn("AI model call gave no answer", "run_id", run.ID.String(), "provider", provider.Name(), "code", code, "error", logger.SanitizeError(err))
		return nil, failed(code)
	}

	p, uc, stop := e.readyToApply(ctx, run)
	if stop != nil {
		return nil, stop
	}
	in := applyInput{content: []byte(strings.TrimSpace(resp.Content)), injection: bundle.InjectionSuspected,
		knowledgeRefs: bundle.KnowledgeRefs, ret: prep.ret, unmasker: bundle.Masker.Unmasker().Until(ctx), findQuote: bundle.FindQuote,
		second: func(ctx context.Context, falsePositive bool, severity vulnerability.Severity) string {
			again, now, err := e.maskerNow(ctx, run.TenantID, finding, prep)
			if err != nil {
				e.logger.Error("AI second question: masking unavailable", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
			}
			ctx, limit := e.asking(ctx, run.Trigger, provider)
			r := aisecond.Ask(ctx, provider, e.budget, aisecond.Config{MaxTokens: e.cfg.MaxTokens, Temperature: e.cfg.Temperature, Timeout: limit},
				aisecond.Request{TenantID: run.TenantID, Payer: prep.payer, Finding: finding, Ceiling: prep.ceiling, Masker: again,
					Asset: now.Asset, Ransomware: now.Ransomware, FalsePositive: falsePositive, Severity: severity, Hidden: now.Hidden})
			run.TokensIn, run.TokensOut = run.TokensIn+r.TokensIn, run.TokensOut+r.TokensOut
			if r.Err != nil {
				e.logger.Warn("AI second question", "run_id", run.ID.String(), "reason", r.Reason, "error", logger.SanitizeError(r.Err))
			}
			return r.Reason
		}}
	actions, cited, err := e.apply(ctx, p, run, finding, kind, in, uc)
	if err != nil {
		return actions, err
	}
	if len(bundle.KnowledgeRefs) > 0 {
		e.record(ctx, run, prep.ret, bundle, cited)
	}
	e.finish(ctx, run, aidom.RunCompleted, nil)
	return actions, nil
}

// callTime is how long a run waits for its answer: its own limit, or the time the
// connection has for an answer when that is longer, with room for the way there.
func (e *BuiltinExecutor) callTime(p llm.Provider) time.Duration {
	return max(e.cfg.Timeout, llm.AnswerTime(p)+answerWay)
}

// answerWay is the time around an answer: the way there and back.
const answerWay = 30 * time.Second

// MaxRunTime is the longest a run a person asked for takes: two questions to a
// connection with the longest time for an answer, and the reads and writes around
// them. Each question has the time of its own connection (callTime).
const MaxRunTime = 2*(llm.MaxAnswerTime+answerWay) + time.Minute

// asking is how a run asks the model, every question alike: a run nobody asked for
// leaves the last free place at the model to people, and can wait for one longer.
func (e *BuiltinExecutor) asking(ctx context.Context, trigger aidom.Trigger, p llm.Provider) (context.Context, time.Duration) {
	if trigger == aidom.TriggerOnDemand {
		return ctx, e.callTime(p)
	}
	return llm.Background(ctx, scheduledPlaceWait), e.callTime(p) + scheduledPlaceWait
}

// maskerNow is a masker by the setting as it is now, for a second question to
// the connection of the first: real data may have been turned off since. Its
// answer holds no names, so its mapping is not kept. The input it was made of holds
// the facts of that moment.
func (e *BuiltinExecutor) maskerNow(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, prep *prepared) (*aimask.Masker, aibundle.Input, error) {
	key := make([]byte, aimask.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, aibundle.Input{}, err
	}
	in, err := e.inputs.BundleInput(ctx, tenantID, f, prep.ceiling, prep.settings.Connection(), key)
	if err != nil {
		return nil, aibundle.Input{}, err
	}
	m, err := aibundle.NewMasker(in)
	return m, in, err
}

// scheduledPlaceWait is how long an AI agent's own run waits for a place.
const scheduledPlaceWait = 2 * time.Minute

// spend records what a call cost, whether or not its answer can be used.
func (e *BuiltinExecutor) spend(ctx context.Context, run *aidom.Run, payer tenant.AIPayer, resp *llm.CompletionResponse) {
	if resp == nil {
		return
	}
	run.TokensIn, run.TokensOut = resp.PromptTokens, resp.CompletionTokens
	if e.budget == nil || resp.TotalTokens <= 0 {
		return
	}
	if err := e.budget.Record(context.WithoutCancel(ctx), run.TenantID, payer, resp.TotalTokens); err != nil {
		e.logger.Warn("failed to record AI token usage", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
	}
}

// noAnswer is why a call gave nothing to act on, "" when it did. SECURITY: an
// answer cut at the token limit is none, also when what is there reads as whole.
func noAnswer(resp *llm.CompletionResponse, err error, mode tenant.AIMode) string {
	var wait *llm.WaitError
	switch {
	case errors.As(err, &wait) && wait.Paused:
		return RunErrPaused
	case errors.As(err, &wait):
		return RunErrBusy
	case errors.Is(err, llm.ErrModelNotAvailable) && mode == tenant.AIModeBYOK:
		return RunErrModel
	case errors.Is(err, llm.ErrModelNotAvailable):
		return RunErrPlatformModel
	case errors.Is(err, llm.ErrRefused):
		return RunErrRefused
	case err != nil:
		return RunErrProvider
	case resp.Cut():
		return RunErrAnswerCut
	}
	return ""
}

// prepare runs every check and build step before the model sees anything,
// for the executor the run is on: the organization's AI settings (AI off
// refuses), the use case (off refuses) and the data class ceiling, the
// masked bundle with its mapping saved on the platform, what the run sends
// recorded on the run, and the token budget pre-check. fit, when set,
// shapes the bundle before anything about it is recorded (a worker's job
// size limit).
func (e *BuiltinExecutor) prepare(ctx context.Context, p *Principal, run *aidom.Run, finding *vulnerability.Finding, tpl PromptTemplate,
	executor aidom.Executor, fit func(*aibundle.Bundle) error,
) (*prepared, error) {
	settings, err := e.settings.Get(ctx, run.TenantID, tenant.AISettings{})
	if err != nil {
		return nil, err
	}
	settings.Mode = settings.EffectiveMode()
	if settings.Mode == tenant.AIModeDisabled {
		return nil, refused(RunErrNotConfigured)
	}
	if executor == aidom.ExecutorBuiltin && settings.Mode == tenant.AIModeBYOK && e.ownProviderAllowed != nil && !e.ownProviderAllowed(ctx) {
		return nil, refused(RunErrNotConfigured)
	}
	// The connection the bundle goes to: the one of the settings read above, which
	// the provider is built from, or the AI workers. The data class and the masking
	// are its settings.
	conn := settings.Connection()
	if executor != aidom.ExecutorBuiltin {
		conn = tenant.AIWorkerConnection()
	}
	// The organization's setting of this use case: off refuses the run; the
	// data class sent is the lower of the use case's and the AI agent's
	// ceilings. An unreadable setting fails the run (fail closed).
	uc, err := e.useCase(ctx, run.TenantID, run.UseCase, conn)
	if err != nil {
		return nil, err
	}
	if uc.Mode == aidom.UseCaseOff {
		return nil, refused(RunErrUseCaseOff)
	}
	ceiling, err := aipolicy.ParseClass(string(uc.EffectiveCeiling(p.AIAgent.DataClassCeiling)))
	if err != nil {
		return nil, refused(RunErrPolicyRestricted)
	}
	// tenant_only data never leaves the organization: it reaches only a
	// worker the organization runs, never a model the platform calls.
	if ceiling == aipolicy.ClassTenantOnly && executor != aidom.ExecutorTenantWorker {
		return nil, refused(RunErrPolicyRestricted)
	}

	// The bundle: fields allowed by the ceiling, masked with a key made for
	// this run; the organization's AI egress policy runs first.
	key := make([]byte, aimask.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	in, err := e.inputs.BundleInput(ctx, run.TenantID, finding, ceiling, conn, key)
	if err != nil {
		return nil, err
	}
	ret := e.retrieve(ctx, p, run, finding, &in)
	bundle, err := e.bundles.Build(ctx, in)
	switch {
	case errors.Is(err, aipolicy.ErrRestricted):
		return nil, refused(RunErrPolicyRestricted)
	case errors.Is(err, aibundle.ErrEmpty):
		return nil, refused(RunErrNothingToSend)
	case err != nil:
		return nil, err
	}
	if fit != nil {
		if err := fit(bundle); err != nil {
			return nil, err
		}
	}
	run.DataClass = aidom.DataClass(bundle.DataClass)
	run.BundleDigest = bundle.Digest
	run.InjectionSuspected = bundle.InjectionSuspected
	if finding.HasRowVersion() {
		v := finding.RowVersion()
		run.SubjectRowVersion = &v
	}
	for _, f := range bundle.FieldsSent {
		run.FieldsSent = append(run.FieldsSent, string(f))
	}
	for _, f := range bundle.FieldsWithheld {
		run.FieldsWithheld = append(run.FieldsWithheld, string(f))
	}
	// The mapping stays on the platform: a worker's result is read back
	// through the store.
	if err := e.maps.Save(ctx, run.TenantID, run.ID, key, bundle.Masker.Snapshot()); err != nil {
		return nil, err
	}
	// What the model will see is recorded before the call, so a failed call
	// still shows it; the cited flags follow once the output is read.
	e.record(ctx, run, ret, bundle, nil)

	// Who pays comes from the settings the provider is built from; a run on the
	// organization's own AI worker is the organization's.
	payer := settings.Payer()
	if executor == aidom.ExecutorTenantWorker {
		payer = tenant.AIPayerOrganization
	}
	if e.budget != nil {
		estimate := (len(tpl.Text)+len(bundle.Text))/4 + e.cfg.MaxTokens
		if err := e.budget.Check(ctx, run.TenantID, payer, estimate, run.Trigger.PersonWaits()); err != nil {
			if errors.Is(err, aitriage.ErrBudgetUnavailable) {
				return nil, refused(RunErrBudgetUnread)
			}
			if errors.Is(err, aitriage.ErrOwnLimitReached) {
				return nil, refused(RunErrOwnLimit)
			}
			return nil, refused(RunErrBudgetExhausted)
		}
	}
	return &prepared{settings: settings, payer: payer, bundle: bundle, ret: ret, ceiling: ceiling}, nil
}

// unmaskPayload puts real values back into every string of a validated
// payload. A placeholder the run did not issue stays as text and is reported:
// the model cannot invent a mapping. Secret placeholders are never resolved.
func unmaskPayload(u *aimask.Unmasker, raw json.RawMessage) (json.RawMessage, bool, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false, err
	}
	unknown := false
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			s, un := u.Unmask(t)
			unknown = unknown || len(un) > 0
			return s
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
			return t
		case map[string]any:
			for k := range t {
				t[k] = walk(t[k])
			}
			return t
		}
		return x
	}
	v = walk(v)
	b, err := json.Marshal(v)
	return b, unknown, err
}

// readSuggestion is a suggestion with the real values back in it.
type readSuggestion struct {
	payload json.RawMessage
	quotes  []string
	unknown bool // a placeholder the run did not issue
	err     error
}

// readAll reads every suggestion before anything is done with one of them.
func readAll(u *aimask.Unmasker, in []analyze.Suggestion) []readSuggestion {
	out := make([]readSuggestion, len(in))
	for i, sg := range in {
		r := &out[i]
		r.payload, r.unknown, r.err = unmaskPayload(u, sg.Payload)
		for _, x := range sg.Evidence {
			q, unknown := u.Unmask(x.Quote)
			r.quotes, r.unknown = append(r.quotes, q), r.unknown || len(unknown) > 0
		}
	}
	return out
}

// applyInput is what apply needs about a run's output, from either
// executor: the output document (a model's answer, or the suggestions of a
// worker's result), the bundle's injection flag, the evidence references
// the bundle offered beyond its fields, the knowledge the run retrieved
// (nil: not known here) and the finding's row version when the run built its
// bundle (nil: the finding as read now).
type applyInput struct {
	content       []byte
	injection     bool
	knowledgeRefs []string
	ret           *retrieval
	seenVersion   *int64
	// unmasker is the live masker's, for a run in this process: it also
	// removes secret values the model was given, which the stored mapping
	// never holds (nil: read the stored mapping; a worker gets no secrets).
	unmasker *aimask.Unmasker
	// findQuote looks for a quote in the field it names, as the model saw it.
	findQuote func(ref, quote string) (string, bool)
	// second asks the model again without free text before an opinion that
	// lowers the finding is filed (package aisecond; nil: not possible here).
	second func(ctx context.Context, falsePositive bool, severity vulnerability.Severity) string
	// provenance adds what only the caller knows (the worker, the result).
	provenance func(aidom.Provenance) aidom.Provenance
}

// apply validates the output against the kind's schema, maps placeholders
// back through the stored mapping, and turns each item into the command a
// person would call, as the AI agent:
//
//   - summary, remediation steps, needs-info verdicts and anything the
//     AI agent may not do itself become a comment by the AI agent;
//   - a true-positive verdict confirms a new finding (findings:status),
//     within the organization's switch and limits on changes without a
//     person;
//   - a severity proposal goes through the severity command; a downgrade
//     becomes a severity request (the AI agent can never approve);
//   - a likely-false-positive verdict becomes a false-positive approval
//     request (findings:write), decided by a person.
//
// Output that cites nothing real, quotes text the finding does not hold, carries a placeholder the run did not
// issue, comes from a bundle with injection markers or carries injection
// markers itself is written as a comment only. Model text is written as
// plain text (markdown and HTML are escaped). Before each change the
// finding is read again: if someone else changed it since the AI agent saw
// it, the change is skipped (the AI agent never overwrites a later decision),
// and every command carries the row version it expects. It returns the
// actions and the evidence references the output cited.
func (e *BuiltinExecutor) apply(ctx context.Context, p *Principal, run *aidom.Run, finding *vulnerability.Finding,
	kind analyze.Kind, in applyInput, uc aidom.UseCaseSetting,
) ([]Action, map[string]bool, error) {
	out, err := analyze.ParseOutput(kind.Name, in.content)
	if err != nil {
		return nil, nil, failed(RunErrInvalidOutput)
	}
	unm := in.unmasker
	if unm == nil {
		_, snap, err := e.maps.Load(ctx, run.TenantID, run.ID)
		if err != nil {
			return nil, nil, err
		}
		unm = aimask.NewUnmasker(snap)
	}
	known := make(map[string]bool, len(run.FieldsSent))
	for _, f := range run.FieldsSent {
		known["bundle:"+f] = true
	}
	for _, ref := range in.knowledgeRefs {
		known[ref] = true
	}
	cited := map[string]bool{}

	base := p.Provenance(run)
	if in.provenance != nil {
		base = in.provenance(base)
	}
	ac := &actor{e: e, p: p, run: run, uc: uc, second: in.second, finding: finding.ID(), version: finding.RowVersion(), versioned: finding.HasRowVersion()}
	if in.seenVersion != nil {
		ac.version, ac.versioned = *in.seenVersion, true
	}
	reads := readAll(unm, out.Suggestions)
	if ctx.Err() != nil { // the time ended during the search
		return nil, nil, ctx.Err()
	}
	if unm.Unread() {
		return nil, nil, failed(RunErrAnswerCut)
	}
	actions := make([]Action, 0, len(out.Suggestions))
	for i, sg := range out.Suggestions {
		payload, unknown, err := reads[i].payload, reads[i].unknown, reads[i].err
		if err != nil {
			actions = append(actions, Action{Kind: sg.Kind, Outcome: ActionSkipped, Reason: "invalid_payload"})
			continue
		}
		k, err := aidom.ParseKind(sg.Kind)
		if err != nil {
			actions = append(actions, Action{Kind: sg.Kind, Outcome: ActionSkipped, Reason: "unknown_kind"})
			continue
		}
		norm, err := aidom.NormalizePayload(k, payload)
		if err != nil {
			actions = append(actions, Action{Kind: sg.Kind, Outcome: ActionSkipped, Reason: "invalid_payload"})
			continue
		}
		ev := make([]aidom.Evidence, 0, len(sg.Evidence))
		invented := false
		for j, x := range sg.Evidence {
			if known[x.Ref] && strings.TrimSpace(x.Quote) != "" {
				if _, ok := in.findQuote(x.Ref, x.Quote); !ok {
					invented = true
				}
			}
			ev = append(ev, aidom.Evidence{Ref: x.Ref, Quote: reads[i].quotes[j]})
		}
		clean, reasons := aidom.CheckEvidence(ev, known)
		if invented {
			reasons = append(reasons, aidom.ReviewQuoteNotFound)
		}
		if knowledgeOnly(clean) {
			reasons = append(reasons, ReviewKnowledgeOnly)
		}
		refs := make([]string, 0, len(clean))
		for _, x := range clean {
			cited[x.Ref] = true
			refs = append(refs, x.Ref)
		}
		ac.suffix = sourcesLine(clean, in.ret)
		ac.evidence = ev
		if unknown {
			reasons = append(reasons, aidom.ReviewUnknownPlaceholder)
		}
		if in.injection {
			reasons = append(reasons, aidom.ReviewInjectionSuspected)
		}
		if outputInjection(sg.Payload) {
			reasons = append(reasons, ReviewOutputInjection)
		}
		prov := base
		prov.Evidence = refs
		actions = append(actions, ac.do(aidom.WithProvenance(ctx, prov), k, norm, sg.Confidence, reasons))
		if ac.stop != nil {
			break
		}
	}
	run.Actions = ac.done
	run.ActionLog, run.Outcome = actionLog(actions), runOutcome(actions)
	if ac.stop != nil {
		return actions, cited, ac.stop
	}
	return actions, cited, nil
}

// ReviewOutputInjection: the output itself carries text that matches a
// prompt-injection pattern, so it may only become a comment.
const ReviewOutputInjection = "output_injection_suspected"

// outputInjection reports whether any string of a payload gives orders or
// hides text (aiprompt.SuspiciousAnswer).
func outputInjection(raw json.RawMessage) bool {
	var v any
	return json.Unmarshal(raw, &v) == nil && aiprompt.SuspiciousAnswer(v)
}

// actionLog is the run's action log (codes only), bounded.
func actionLog(actions []Action) []aidom.ActionLogEntry {
	n := len(actions)
	if n > aidom.MaxActionLog {
		n = aidom.MaxActionLog
	}
	out := make([]aidom.ActionLogEntry, 0, n)
	for _, a := range actions[:n] {
		out = append(out, aidom.ActionLogEntry{Kind: a.Kind, Outcome: string(a.Outcome), Reason: a.Reason})
	}
	return out
}

// runOutcome sums up what the run did: applied when any change was made,
// proposed when a request or a held change waits for a person, no_change
// when it only added information, abstained when nothing came of it.
func runOutcome(actions []Action) aidom.RunOutcome {
	out := aidom.OutcomeAbstained
	for _, a := range actions {
		switch {
		case a.Outcome == ActionApplied:
			return aidom.OutcomeApplied
		case a.Outcome == ActionRequested:
			out = aidom.OutcomeProposed
		case a.Outcome == ActionCommented && heldChange(a) && out != aidom.OutcomeProposed:
			out = aidom.OutcomeProposed
		case a.Outcome == ActionCommented && out == aidom.OutcomeAbstained:
			out = aidom.OutcomeNoChange
		}
	}
	return out
}

// heldChange reports a verdict or severity written as a comment because it
// was held back, so a person decides it (not one that agrees with the
// finding as it is).
func heldChange(a Action) bool {
	if a.Kind != string(aidom.KindVerdict) && a.Kind != string(aidom.KindSeverity) {
		return false
	}
	return a.Reason != "" && a.Reason != reasonNotNew
}

// minActConfidence is the confidence below which a verdict or severity is
// written as a comment rather than acted on.
const minActConfidence = 0.5

// actor carries one run's state while the AI agent acts.
type actor struct {
	e         *BuiltinExecutor
	p         *Principal
	run       *aidom.Run
	uc        aidom.UseCaseSetting
	finding   shared.ID
	version   int64
	versioned bool
	conflict  bool
	done      int
	// suffix names the knowledge the current suggestion cited.
	suffix string
	// evidence is what the current suggestion cited, with real values.
	evidence []aidom.Evidence
	// second is applyInput.second.
	second func(ctx context.Context, falsePositive bool, severity vulnerability.Severity) string
	// stop: what the run needs was switched off or taken away during the
	// second question (readyToApply). Nothing more is written.
	stop *runError
}

func (a *actor) do(ctx context.Context, k aidom.Kind, payload json.RawMessage, confidence float64, reasons []string) Action {
	// Only a clean, confident item may change the finding, and only when the
	// organization lets this use case apply on its own (auto_apply, at or
	// above its minimum confidence). Otherwise it stays a suggestion: the
	// AI agent's comment, for a person to act on.
	mayChange := len(reasons) == 0 && confidence >= minActConfidence && !a.conflict && a.uc.MayApply(confidence)
	hold := a.holdReason(reasons, confidence)
	switch k {
	case aidom.KindSummary:
		var v aidom.SummaryPayload
		_ = json.Unmarshal(payload, &v)
		return a.comment(ctx, k, "AI analysis: "+plainText(v.Text), "")
	case aidom.KindRemediationSteps:
		var v aidom.RemediationPayload
		_ = json.Unmarshal(payload, &v)
		var b strings.Builder
		b.WriteString("AI remediation plan:")
		for i, st := range v.Steps {
			fmt.Fprintf(&b, "\n%d. %s", i+1, plainText(st.Description))
		}
		return a.comment(ctx, k, b.String(), "")
	case aidom.KindVerdict:
		var v aidom.VerdictPayload
		_ = json.Unmarshal(payload, &v)
		text := "AI verdict: " + v.Verdict + ". " + plainText(v.Reason)
		switch {
		case !mayChange:
			return a.comment(ctx, k, text, hold)
		case v.Verdict == aidom.VerdictLikelyFalsePositive && a.userTriggered():
			// The person who started this run could otherwise approve the
			// request it files as the "second person" (RFC-132 D7).
			return a.comment(ctx, k, text, reasonTriggeredByUser)
		case v.Verdict == aidom.VerdictLikelyFalsePositive && !a.supportsLowering(ctx, false):
			return a.comment(ctx, k, "AI verdict: unsure. "+plainText(v.Reason)+unsureNote[reasonNoIndependentEvidence], reasonNoIndependentEvidence)
		case v.Verdict == aidom.VerdictLikelyFalsePositive && a.p.Can("findings:write"):
			why := a.secondLook(ctx, true, "", confidence, "findings:write")
			if a.stop != nil {
				return Action{Kind: string(k), Outcome: ActionSkipped, Reason: a.stop.code}
			}
			if note := unsureNote[why]; note != "" {
				text = "AI verdict: unsure. " + plainText(v.Reason) + note
			}
			if why != "" {
				return a.comment(ctx, k, text, why)
			}
			return a.change(ctx, k, text, func() (ActionOutcome, error) {
				err := a.e.commands.RequestFalsePositive(ctx, a.run.TenantID, a.finding, a.p.AIAgent.ID, aiJustification(v.Reason))
				return ActionRequested, err
			})
		case v.Verdict == aidom.VerdictTruePositive && a.p.Can("findings:status"):
			f, err := a.e.findings.GetByID(ctx, a.run.TenantID, a.finding)
			if err != nil || f.Status() != vulnerability.FindingStatusNew {
				return a.comment(ctx, k, text, reasonNotNew)
			}
			return a.change(ctx, k, text, func() (ActionOutcome, error) {
				// A change without a person: within the organization's
				// switch and limits, asked at this moment so a pause stops
				// runs already in flight.
				// Without the gate wired, nothing changes on its own (fail
				// closed).
				if a.e.autonomy == nil {
					return ActionSkipped, heldError{reason: aidom.HoldAutonomyPaused}
				}
				if ok, why := a.e.autonomy.AllowAutomaticChange(ctx, a.run.TenantID); !ok {
					return ActionSkipped, heldError{reason: why}
				}
				return ActionApplied, a.e.commands.SetStatus(ctx, a.run.TenantID, a.finding, a.p.AIAgent.ID,
					string(vulnerability.FindingStatusConfirmed))
			})
		}
		return a.comment(ctx, k, text, "not_permitted")
	case aidom.KindSeverity:
		var v aidom.SeverityPayload
		_ = json.Unmarshal(payload, &v)
		text := "AI severity: " + v.Severity + ". " + plainText(v.Reason)
		if !mayChange || !a.p.Can("findings:severity") {
			return a.comment(ctx, k, text, hold)
		}
		// A severity never changes without a person: a raise (or the same
		// severity) stays a suggestion; a downgrade becomes a severity request
		// a person decides. When the finding cannot be read, fail closed.
		f, err := a.e.findings.GetByID(ctx, a.run.TenantID, a.finding)
		to, perr := vulnerability.ParseSeverity(v.Severity)
		if err != nil || perr != nil {
			return a.comment(ctx, k, text, "finding_unavailable")
		}
		if !vulnerability.IsSeverityDowngrade(f.Severity(), to) {
			return a.comment(ctx, k, text, reasonSeverityNeedsPerson)
		}
		reason := v.Reason
		if words := aibundle.PersonDecidesWords(aibundle.PersonDecides(f, a.reach(ctx, f), to)); words != "" {
			note := "Please decide with care: " + words + "."
			text += "\n\n" + note
			reason = note + " " + reason // first, so that a long reason does not cut it off
		}
		if a.userTriggered() {
			// The request could be approved by the person who triggered the
			// run as the second person (RFC-132 D7): leave it as a comment.
			return a.comment(ctx, k, text, reasonTriggeredByUser)
		}
		if !a.supportsLowering(ctx, true) {
			return a.comment(ctx, k, text+unsureNote[reasonNoIndependentEvidence], reasonNoIndependentEvidence)
		}
		why := a.secondLook(ctx, false, to, confidence, "findings:severity")
		if a.stop != nil {
			return Action{Kind: string(k), Outcome: ActionSkipped, Reason: a.stop.code}
		}
		if why != "" {
			return a.comment(ctx, k, text+unsureNote[why], why)
		}
		return a.change(ctx, k, text, func() (ActionOutcome, error) {
			requested, err := a.e.commands.ChangeSeverity(ctx, a.run.TenantID, a.finding, a.p.AIAgent.ID, v.Severity, aiJustification(reason))
			if requested {
				return ActionRequested, err
			}
			return ActionApplied, err
		})
	}
	return Action{Kind: string(k), Outcome: ActionSkipped, Reason: "unknown_kind"}
}

// reasonNoIndependentEvidence: an opinion that lowers the finding rests only
// on text that came with it.
const reasonNoIndependentEvidence = "no_independent_evidence"

// unsureNote says in the comment why an opinion that lowers the finding waits
// for a person.
var unsureNote = map[string]string{
	reasonNoIndependentEvidence: "\n\nPlease decide: only the finding's own text speaks for this.",
	aisecond.ReasonDisagrees:    "\n\nPlease decide: asked again without the finding's own text, the AI did not come to this opinion.",
	aisecond.ReasonNotAsked:     "\n\nPlease decide: the AI could not be asked a second time.",
	aisecond.ReasonWorker:       "\n\nPlease decide: this is the opinion of an AI worker, and the platform cannot check it with a second question.",
}

// supportsLowering reports whether the current suggestion quotes evidence the
// platform or a tool made (aibundle.SupportsLowering).
func (a *actor) supportsLowering(ctx context.Context, severity bool) bool {
	f, err := a.e.findings.GetByID(ctx, a.run.TenantID, a.finding)
	return err == nil && aibundle.SupportsLowering(f, a.reach(ctx, f), a.evidence, severity)
}

// reach is the platform's own answer at this moment. When it cannot be read it is
// "not known", which supports no lower severity.
func (a *actor) reach(ctx context.Context, f *vulnerability.Finding) vulnerability.InternetReach {
	unknown := vulnerability.InternetReach{State: vulnerability.InternetReachUnknown}
	if a.e.inputs == nil {
		return unknown
	}
	r, err := a.e.inputs.InternetReach(ctx, a.run.TenantID, f)
	if err != nil {
		a.e.logger.Warn("reachability of the finding not read", "run_id", a.run.ID.String(), "error", logger.SanitizeError(err))
		return unknown
	}
	return r
}

// secondLook asks again without the finding's own text and returns why the
// opinion stays a suggestion, "" when it may be filed. A run without a second
// question (an AI worker's result) files nothing that lowers a finding.
//
// The question takes time, so everything that may stop the run is read again
// after it (readyToApply). What that read returns counts from here on: the
// rights, the use case, and a.stop, after which nothing is written.
func (a *actor) secondLook(ctx context.Context, falsePositive bool, severity vulnerability.Severity, confidence float64, perm string) string {
	if a.second == nil {
		return aisecond.ReasonWorker
	}
	why := a.second(ctx, falsePositive, severity)
	p, uc, stop := a.e.readyToApply(ctx, a.run)
	if stop != nil {
		a.stop = stop
		return stop.code
	}
	a.p, a.uc = p, uc
	if why == "" && (!uc.MayApply(confidence) || !p.Can(perm)) {
		return a.holdReason(nil, confidence)
	}
	return why
}

// reasonNotNew: a true-positive verdict on a finding that is no longer new
// (it agrees with a decision already made, or comes too late to apply).
const reasonNotNew = "not_new"

// heldError holds a change as a suggestion for a reason that is not a
// refusal of the command (the organization's switch or limits).
type heldError struct{ reason string }

func (h heldError) Error() string { return h.reason }

// reasonTriggeredByUser: a run a person started never files a risk-lowering
// request (false positive, severity downgrade), because that person could
// approve it as the second person. The suggestion is left as a comment.
const reasonTriggeredByUser = "triggered_by_user"

// userTriggered reports whether a person started this run (on demand), as
// opposed to a schedule or an event.
func (a *actor) userTriggered() bool { return a.run.TriggeredBy != nil && !a.run.TriggeredBy.IsZero() }

// Reasons a result stayed a suggestion because of the use case setting.
const (
	// reasonSuggestMode: the use case is in suggest mode.
	reasonSuggestMode = "suggest_mode"
	// reasonBelowMinConfidence: under the use case's minimum confidence.
	reasonBelowMinConfidence = "below_min_confidence"
	// reasonSeverityNeedsPerson: a severity raise is never applied on its own.
	reasonSeverityNeedsPerson = "severity_needs_person"
)

// holdReason says why an item would stay a suggestion (the first that
// applies); "not_permitted" when nothing in the item or the setting holds it
// back (the AI agent lacks the permission).
func (a *actor) holdReason(reasons []string, confidence float64) string {
	switch {
	case len(reasons) > 0:
		return reasons[0]
	case a.conflict:
		return "finding_changed"
	case confidence < minActConfidence:
		return "low_confidence"
	case a.uc.Mode != aidom.UseCaseAutoApply:
		return reasonSuggestMode
	case !a.uc.MayApply(confidence):
		return reasonBelowMinConfidence
	}
	return "not_permitted"
}

// aiJustification bounds the model's reason as a request justification.
func aiJustification(reason string) string {
	reason = plainText(strings.TrimSpace(reason))
	if reason == "" {
		reason = "Proposed by the AI agent."
	}
	if r := []rune(reason); len(r) > 1900 {
		reason = string(r[:1900])
	}
	return reason
}

// comment writes text as the AI agent's comment (when it may comment).
func (a *actor) comment(ctx context.Context, k aidom.Kind, text, reason string) Action {
	if !a.p.Can("findings:comment") {
		return Action{Kind: string(k), Outcome: ActionSkipped, Reason: "not_permitted"}
	}
	if r := []rune(text); len(r) > 9000 {
		text = string(r[:9000])
	}
	text += a.suffix
	// A comment may move the finding's row version; the AI agent keeps track
	// of its own writes so they never read as someone else's change.
	unchanged := a.unchangedSinceSeen(ctx)
	if err := a.e.commands.Comment(ctx, a.run.TenantID, a.finding, a.p.AIAgent.ID, text); err != nil {
		a.e.logger.Warn("AI agent comment failed", "run_id", a.run.ID.String(), "error", logger.SanitizeError(err))
		return Action{Kind: string(k), Outcome: ActionSkipped, Reason: "command_refused"}
	}
	a.done++
	if unchanged {
		a.refreshSeen(ctx)
	} else {
		a.conflict = true
	}
	return Action{Kind: string(k), Outcome: ActionCommented, Reason: reason}
}

// change runs one finding change as the AI agent after checking nobody changed
// the finding since the AI agent last saw it; the command carries that row
// version. A refusal (pending request, lifecycle, conflict) is written as a
// comment instead.
func (a *actor) change(ctx context.Context, k aidom.Kind, text string, cmd func() (ActionOutcome, error)) Action {
	cur, err := a.e.findings.GetByID(ctx, a.run.TenantID, a.finding)
	if err != nil {
		return Action{Kind: string(k), Outcome: ActionSkipped, Reason: "finding_unavailable"}
	}
	if a.versioned && cur.HasRowVersion() && cur.RowVersion() != a.version {
		a.conflict = true
		return a.comment(ctx, k, text, "finding_changed")
	}
	if cur.HasRowVersion() {
		ctx = vulnerability.WithExpectedRowVersion(ctx, a.finding, cur.RowVersion())
	}
	outcome, err := cmd()
	if err != nil {
		var held heldError
		if errors.As(err, &held) {
			return a.comment(ctx, k, text, held.reason)
		}
		var conflict *vulnerability.FindingConflictError
		if errors.As(err, &conflict) {
			a.conflict = true
			return a.comment(ctx, k, text, "finding_changed")
		}
		a.e.logger.Info("AI agent command refused", "run_id", a.run.ID.String(), "kind", string(k), "error", logger.SanitizeError(err))
		return a.comment(ctx, k, text, "command_refused")
	}
	a.done++
	a.refreshSeen(ctx)
	return Action{Kind: string(k), Outcome: outcome}
}

// unchangedSinceSeen reports whether the finding's row version is still the
// one the AI agent last saw.
func (a *actor) unchangedSinceSeen(ctx context.Context) bool {
	if !a.versioned {
		return true
	}
	cur, err := a.e.findings.GetByID(ctx, a.run.TenantID, a.finding)
	if err != nil || !cur.HasRowVersion() {
		return true
	}
	return cur.RowVersion() == a.version
}

// refreshSeen records the row version after the AI agent's own write.
func (a *actor) refreshSeen(ctx context.Context) {
	if after, err := a.e.findings.GetByID(ctx, a.run.TenantID, a.finding); err == nil && after.HasRowVersion() {
		a.version, a.versioned = after.RowVersion(), true
	}
}
