package aianalysis

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Principal is an AI agent resolved for one run: what it may do now and who
// answers for it. Every command the executor calls for the AI agent passes
// through Require and AssertFinding first.
type Principal struct {
	AIAgent *aidom.AIAgent
	// Asker is the person who asked for the run; nil when nobody did.
	Asker *shared.ID
	// People are those whose rights and scope bound the AI agent now: the
	// asker alone, or the accountable people of a run nobody asked for.
	People      []shared.ID
	permissions map[string]bool
	scope       FindingScope
}

// Can reports whether the AI agent holds an effective permission.
func (p *Principal) Can(perm string) bool { return p.permissions[perm] }

// Permissions lists the effective permissions.
func (p *Principal) Permissions() []string {
	out := make([]string, 0, len(p.permissions))
	for k := range p.permissions {
		out = append(out, k)
	}
	return out
}

// Require refuses an action the AI agent may not take.
func (p *Principal) Require(perm string) error {
	if !p.Can(perm) {
		return fmt.Errorf("%w (%s)", aidom.ErrNotAllowed, perm)
	}
	return nil
}

// ErrAsker: the person who asked for the run may not have it, or no longer.
var ErrAsker = errors.New("the person who asked may not have this AI run")

// askerError is ErrAsker and its cause for errors.Is; its text never carries
// the cause's.
type askerError struct{ cause error }

func (e *askerError) Error() string   { return ErrAsker.Error() }
func (e *askerError) Unwrap() []error { return []error{ErrAsker, e.cause} }

// askerUnreadError: the rights of the person who asked could not be read, so
// nobody knows whether they may have the run.
type askerUnreadError struct{ cause error }

func (e *askerUnreadError) Error() string {
	return "read the rights of the person who asked: " + e.cause.Error()
}
func (e *askerUnreadError) Unwrap() error { return e.cause }

// askerScopeError tells a finding the person may not see (not found) from a
// check that failed. A read that fails inside the enforcer is logged there and
// arrives as not found too, which is a no here.
func askerScopeError(err error) error {
	if errors.Is(err, shared.ErrNotFound) {
		return &askerError{cause: err}
	}
	return &askerUnreadError{cause: err}
}

// AssertFinding refuses a finding outside the AI agent's own data scope, or
// outside the scope of everybody in People: the person who asked, or the
// accountable people (out of scope reads as not found).
func (p *Principal) AssertFinding(ctx context.Context, findingID shared.ID) error {
	if err := p.scope.AssertFindingForUser(ctx, p.AIAgent.TenantID, p.AIAgent.ID, findingID); err != nil {
		return err
	}
	if p.Asker != nil {
		if err := p.scope.AssertFindingCampaignForUser(ctx, p.AIAgent.TenantID, *p.Asker, findingID); err != nil {
			return askerScopeError(err)
		}
		if err := p.scope.AssertFindingForUser(ctx, p.AIAgent.TenantID, *p.Asker, findingID); err != nil {
			return askerScopeError(err)
		}
		return nil
	}
	for _, person := range p.People {
		err := p.scope.AssertFindingForUser(ctx, p.AIAgent.TenantID, person, findingID)
		if err == nil {
			return nil
		}
		if !errors.Is(err, shared.ErrNotFound) && !errors.Is(err, datascope.ErrInactivePrincipal) {
			return err
		}
	}
	return fmt.Errorf("%w: finding not found", shared.ErrNotFound)
}

// Provenance is what the AI agent's changes in run carry.
func (p *Principal) Provenance(run *aidom.Run) aidom.Provenance {
	return aidom.Provenance{
		TenantID: p.AIAgent.TenantID, AIAgentID: p.AIAgent.ID, AIAgentName: p.AIAgent.Name, RunID: run.ID, Executor: run.Executor,
		Provider: run.Provider, Model: run.Model, PromptTemplateID: run.PromptTemplateID,
		PromptTemplateDigest: run.PromptTemplateDigest, Accountable: p.AIAgent.Owners, TriggeredBy: run.TriggeredBy,
	}
}

// Principal resolves an AI agent for a run, fail closed: the organization
// consented to AI, the AI agent is active, at least one accountable owner is
// active, the attestation is fresh, and something is left of its preset once
// the ceiling (what the accountable people hold) and the deny list are
// applied. A failed check pauses the AI agent (audited) and returns a
// PausedError.
//
// asker is the person who asked for the run, nil when nobody did (a schedule,
// an event). Their rights then take the place of the accountable people's: the
// AI agent does what both it and they may do. A person without the rights is
// refused (ErrAsker); that never pauses the AI agent.
func (s *Service) Principal(ctx context.Context, tenantID, aiAgentID shared.ID, asker *shared.ID) (*Principal, error) {
	// Read-only assistance runs under the viewer and never becomes an AI agent.
	if err := aidom.RefuseAssist(ctx); err != nil {
		return nil, err
	}
	if s.consent != nil {
		ok, err := s.consent.AIConsented(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: AI is off for this organization", shared.ErrConflict)
		}
	}
	a, err := s.aiAgents.Get(ctx, tenantID, aiAgentID)
	if err != nil {
		return nil, err
	}
	if a.Status != aidom.StatusActive {
		return nil, &aidom.PausedError{Reason: a.PauseReason}
	}
	now := s.now()
	people, err := s.aiAgents.PeopleOf(ctx, tenantID, a.Owners, now)
	if err != nil {
		return nil, err
	}
	if r := a.HealthReason(now, len(people)); r != "" {
		if err := s.pauseFor(ctx, a, r); err != nil {
			return nil, err
		}
		return nil, &aidom.PausedError{Reason: r}
	}
	if asker != nil {
		if err := s.scope.AssertMayAct(ctx, tenantID, *asker); err != nil {
			if errors.Is(err, datascope.ErrInactivePrincipal) {
				return nil, &askerError{cause: aidom.ErrNotAllowed}
			}
			return nil, &askerUnreadError{cause: err}
		}
		people = []shared.ID{*asker}
	}
	// The AI agent's permissions come from its preset in code; it holds no
	// database role (a trigger refuses one), so nothing outside this service
	// can widen it.
	all, ceil, err := s.ceiling(ctx, tenantID, people)
	if err != nil && asker != nil {
		return nil, &askerUnreadError{cause: err}
	}
	if err != nil {
		return nil, err
	}
	eff := aidom.Effective(a.Preset.Permissions(), all, ceil)
	if len(eff) == 0 && asker != nil {
		return nil, &askerError{cause: aidom.ErrNotAllowed}
	}
	if len(eff) == 0 {
		if err := s.pauseFor(ctx, a, aidom.PauseNoPermissions); err != nil {
			return nil, err
		}
		return nil, &aidom.PausedError{Reason: aidom.PauseNoPermissions}
	}
	perms := make(map[string]bool, len(eff))
	for _, p := range eff {
		perms[p] = true
	}
	return &Principal{AIAgent: a, Asker: asker, People: people, permissions: perms, scope: s.scope}, nil
}

// DefaultAgent picks the AI agent for a finding when the trigger names none:
// the first active AI agent (by name) that may read the finding.
func (s *Service) DefaultAIAgent(ctx context.Context, tenantID, findingID shared.ID, asker *shared.ID) (*Principal, error) {
	list, err := s.aiAgents.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var lastPaused error
	for _, a := range list {
		if a.Status != aidom.StatusActive {
			continue
		}
		p, err := s.Principal(ctx, tenantID, a.ID, asker)
		if err != nil {
			var pe *aidom.PausedError
			if errors.As(err, &pe) {
				lastPaused = err
				continue
			}
			return nil, err
		}
		if err := p.AssertFinding(ctx, findingID); err == nil {
			return p, nil
		} else if !errors.Is(err, shared.ErrNotFound) {
			return nil, err
		}
	}
	if lastPaused != nil {
		return nil, lastPaused
	}
	return nil, aidom.ErrAIAgentNotFound
}

// ErrBudget: the AI agent used its runs for this hour or its tokens for this
// month.
var ErrBudget = fmt.Errorf("%w: the AI agent reached its limit", shared.ErrConflict)

// StartRunInput starts a run.
type StartRunInput struct {
	Principal   *Principal
	UseCase     aidom.UseCase
	Kind        string
	SubjectType aidom.SubjectType
	SubjectID   shared.ID
	Executor    aidom.Executor
	DataClass   aidom.DataClass
	Trigger     aidom.Trigger
	TriggeredBy *shared.ID
	// Deadline bounds the run (0: aidom.RunDeadline).
	Deadline time.Duration
}

// StartRun records a run for the principal after its budgets: runs this
// hour and tokens this month. A run in the API process starts running; a run
// on a worker is queued until a worker takes its job (it gets its sensor
// then). The accountable owners are snapshotted on the run.
func (s *Service) StartRun(ctx context.Context, in StartRunInput) (*aidom.Run, error) {
	if err := aidom.RefuseAssist(ctx); err != nil {
		return nil, err
	}
	a := in.Principal.AIAgent
	now := s.now().UTC()
	runs, _, err := s.runs.Usage(ctx, a.TenantID, a.ID, now.Add(-time.Hour))
	if err != nil {
		return nil, err
	}
	if runs >= a.RunsPerHour {
		return nil, ErrBudget
	}
	if a.TokensMonth > 0 {
		monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		_, tokens, err := s.runs.Usage(ctx, a.TenantID, a.ID, monthStart)
		if err != nil {
			return nil, err
		}
		if tokens >= a.TokensMonth {
			return nil, ErrBudget
		}
	}
	limit := in.Deadline
	if limit <= 0 {
		limit = aidom.RunDeadline
	}
	deadline := now.Add(limit)
	run := &aidom.Run{
		ID: shared.NewID(), TenantID: a.TenantID, AIAgentID: &a.ID, UseCase: in.UseCase, Kind: in.Kind,
		SubjectType: in.SubjectType, SubjectID: in.SubjectID, Executor: in.Executor, Status: aidom.RunRunning,
		DataClass: in.DataClass, Trigger: in.Trigger, TriggeredBy: in.TriggeredBy, Accountable: a.Owners,
		DeadlineAt: &deadline, StartedAt: &now,
	}
	if in.Executor == aidom.ExecutorTenantWorker || in.Executor == aidom.ExecutorPlatformWorker {
		run.Status, run.StartedAt = aidom.RunQueued, nil
	}
	if err := s.runs.CreateRun(ctx, run); err != nil {
		return nil, err
	}
	return run, nil
}

// jobTokens is the token budget of one job: limit, or less when the AI
// agent's monthly tokens are limited and fewer are left.
func (s *Service) jobTokens(ctx context.Context, a *aidom.AIAgent, limit int) (int, error) {
	if a.TokensMonth <= 0 {
		return limit, nil
	}
	now := s.now().UTC()
	_, used, err := s.runs.Usage(ctx, a.TenantID, a.ID, time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		return 0, err
	}
	return min(limit, a.TokensMonth-used), nil
}

// FinishRun stores a run's outcome.
func (s *Service) FinishRun(ctx context.Context, run *aidom.Run) error {
	if run.CompletedAt == nil && !run.Status.IsLive() {
		now := s.now().UTC()
		run.CompletedAt = &now
	}
	return s.runs.UpdateRun(ctx, run)
}

// GetRun returns one run; the caller must be able to see its subject.
func (s *Service) GetRun(ctx context.Context, tenantID, viewerID, runID shared.ID) (*aidom.Run, error) {
	run, err := s.runs.GetRun(ctx, tenantID, runID)
	if err != nil {
		return nil, err
	}
	// Only subjects with a scope check are readable; any other subject type
	// answers not found until it has one.
	if run.SubjectType != aidom.SubjectFinding || s.scope == nil {
		return nil, aidom.ErrRunNotFound
	}
	if err := s.scope.AssertFindingForUser(ctx, tenantID, viewerID, run.SubjectID); err != nil {
		return nil, aidom.ErrRunNotFound
	}
	return run, nil
}

// ListRunsForFinding lists a finding's runs, newest first; the caller must
// be able to see the finding.
func (s *Service) ListRunsForFinding(ctx context.Context, tenantID, viewerID, findingID shared.ID) ([]*aidom.Run, error) {
	if s.scope != nil {
		if err := s.scope.AssertFindingForUser(ctx, tenantID, viewerID, findingID); err != nil {
			return nil, err
		}
	}
	return s.runs.ListRunsBySubject(ctx, tenantID, aidom.SubjectFinding, findingID, 20)
}

// AssertViewer refuses a finding outside a person's data scope (out of scope
// reads as not found).
func (s *Service) AssertViewer(ctx context.Context, tenantID, viewerID, findingID shared.ID) error {
	if s.scope == nil {
		return fmt.Errorf("%w: finding not found", shared.ErrNotFound)
	}
	return s.scope.AssertFindingForUser(ctx, tenantID, viewerID, findingID)
}
