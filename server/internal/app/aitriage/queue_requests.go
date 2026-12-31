package aitriage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The asking side of the queue (docs/specs/ai-work-queue.md): what is queued,
// joined, answered from the last result, taken back and paused.

// SetQueue wires the store of the waiting runs. wake tells this replica's worker
// that there is work; the others look by themselves.
func (s *AITriageService) SetQueue(q aitriagedom.Queue, wake func()) { s.queue, s.wakeQueue = q, wake }

var errNoQueue = errors.New("AI triage: no queue")

// asking is what an organization's requests have in common.
type asking struct {
	settings   tenant.AISettings
	connection string
	shared     bool
}

// readyToAsk refuses what cannot run, before anything is queued: AI turned off,
// not set up or not allowed, or the use case off. The worker checks it again.
func (s *AITriageService) readyToAsk(ctx context.Context, tenantID shared.ID) (*asking, error) {
	if _, err := s.tenantRepo.GetByID(ctx, tenantID); err != nil {
		return nil, fmt.Errorf("failed to get tenant: %w", err)
	}
	settings, err := s.loadAISettings(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to read AI settings: %w", err)
	}
	settings.Mode = settings.EffectiveMode()
	if settings.Mode == tenant.AIModeDisabled {
		return nil, ErrAIDisabled
	}
	if s.ownProviderBlocked(ctx, settings.Mode) {
		return nil, ErrOwnProviderNotAllowed
	}
	if err := s.platformReady(ctx, settings.Mode); err != nil {
		return nil, err
	}
	if err := s.requireTriageOn(ctx, tenantID); err != nil {
		return nil, err
	}
	if s.queue == nil {
		return nil, errNoQueue
	}
	a := &asking{settings: settings}
	a.connection, a.shared = llm.ConnectionOf(settings.Mode, tenantID.String())
	return a, nil
}

// personOf reads the person of a request; nil for a workflow's.
func personOf(userID *string) (*shared.ID, error) {
	if userID == nil || *userID == "" {
		return nil, nil
	}
	id, err := shared.IDFromString(*userID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	return &id, nil
}

// lastAnswer is the finding's last completed result when nothing that was sent
// for it has changed since: the finding's fields, the masking, the data class,
// the model, the prompt. nil: a new call would say something new.
func (s *AITriageService) lastAnswer(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, a *asking) *TriageResultResponse {
	last, err := s.triageRepo.LastAnswer(ctx, tenantID, f.ID())
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			s.logger.Warn("AI triage: last result not read; asking again", "error", err)
		}
		return nil
	}
	if last.Input() == "" || !s.outputValidator.complete(last) {
		return nil
	}
	useCase, err := s.triageSetting(ctx, tenantID, a.settings.Connection())
	if err != nil {
		return nil
	}
	provider, err := s.llmFactory.CreateProviderForTenant(tenantID.String(), a.settings)
	if err != nil {
		return nil
	}
	ceiling, err := aipolicy.ParseClass(string(useCase.Ceiling))
	if err != nil {
		return nil
	}
	rec := s.readRecorded(ctx, f, ceiling, a.settings.Connection())
	if in, err := s.inputHash(ctx, tenantID, f, useCase, provider, a.settings.Connection(), rec); err != nil || in != last.Input() {
		return nil
	}
	return s.toTriageResultResponse(last)
}

// fenceTag is the random part of a prompt.
var fenceTag = regexp.MustCompile(`untrusted-[0-9a-f]+`)

// factsVersion begins the input of an analysis that was asked with the facts of the
// finding's page and with the recorded evidence. Raise it when an answer from before
// a change must be marked as asked with older information.
const factsVersion = "facts2:"

// olderInformation reports an analysis that was asked before that. The question of
// a check has its own version.
func olderInformation(r *aitriagedom.TriageResult) bool {
	return r.Status() == aitriagedom.TriageStatusCompleted && !strings.HasPrefix(r.Input(), checkInput) && !strings.HasPrefix(r.Input(), factsVersion)
}

// inputHash identifies what a call sends, and to which model. The prompt is
// built as for a call, with a fixed key: the placeholders are then the same for
// the same values. SECURITY: this prompt is hashed only, never sent.
func (s *AITriageService) inputHash(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, useCase aidom.UseCaseSetting, provider llm.Provider, conn tenant.AIConnection, rec recorded) (string, error) {
	ceiling, err := aipolicy.ParseClass(string(useCase.Ceiling))
	if err != nil {
		return "", err
	}
	masker, in, err := s.maskerWithKey(ctx, tenantID, f, ceiling, conn, make([]byte, aimask.KeySize))
	if err != nil {
		return "", err
	}
	prompt, _, _ := s.buildTriagePromptSafe(f, ceiling, masker, knownOf(in, rec))
	sum := sha256.Sum256([]byte(strings.Join([]string{
		provider.Name(), provider.Model(), string(useCase.Ceiling), triageSystemPrompt, fenceTag.ReplaceAllString(prompt, ""),
	}, "\x00")))
	return factsVersion + hex.EncodeToString(sum[:]), nil
}

// Field names of the audit entries and of a queued answer.
const (
	keyFindingID = "finding_id"
	keyStatus    = "status"
	keyResultID  = "triage_result_id"
	keyScope     = "scope"
)

// announceChanged tells the finding's page that something changed about its AI
// work. SECURITY: the event carries no state, model or error; the page reads
// them through the normal route, which checks the reader's rights then.
func (s *AITriageService) announceChanged(tenantID, findingID shared.ID) {
	if s.triageBroadcaster == nil {
		return
	}
	s.triageBroadcaster.BroadcastTriage("triage:"+findingID.String(), map[string]any{
		"type": "ai.changed", "id": findingID.String(),
	}, tenantID.String())
}

// WaitingRun is what the person sees of a run that has not ended.
type WaitingRun struct {
	// Mine: they wait for it, and can take their request back.
	Mine bool `json:"mine"`
	// Ahead is how many runs of the organization go before it. Nil when none
	// does, or when it runs or stands still. What other organizations have on a
	// shared connection is never told.
	Ahead *int `json:"ahead,omitempty"`
	// AboutSeconds is a rough time until the answer, once it can be told; in
	// steps of 1, 2, 5, 10, 20, 30 and 60 minutes on a shared connection.
	AboutSeconds int `json:"about_seconds,omitempty"`
	// Reason is why it stands still: paused, budget_exhausted, provider_away.
	Reason string `json:"wait_reason,omitempty"`
}

// aheadMost is where counting the runs ahead stops ("more than 100").
const aheadMost = 101

// waitingRun describes the finding's live run; nil when there is none.
func (s *AITriageService) waitingRun(ctx context.Context, tenantID, person, findingID shared.ID) (*WaitingRun, error) {
	if s.queue == nil {
		return nil, nil
	}
	state, err := s.queue.State(ctx, tenantID, person, findingID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := &WaitingRun{Mine: state.Mine, Reason: state.Reason}
	if state.Running || state.Reason != "" || state.Connection == "" {
		return out, nil
	}
	place, err := s.queue.Place(ctx, tenantID, findingID, aheadMost)
	if errors.Is(err, shared.ErrNotFound) { // it began just now
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	settings, err := s.loadAISettings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	settings.Mode = settings.EffectiveMode()
	_, isShared := llm.ConnectionOf(settings.Mode, tenantID.String())
	if place.Ahead > 0 {
		out.Ahead = &place.Ahead
	}
	if state.Typical > 0 {
		places := 1
		if p, err := s.llmFactory.CreateProviderForTenant(tenantID.String(), settings); err == nil {
			places = max(1, llm.PlacesOf(p))
		}
		about := time.Duration((place.Ahead+place.Others)/places+1) * state.Typical
		out.AboutSeconds = int(aitriagedom.AboutShown(about, isShared).Round(time.Second).Seconds())
	}
	return out, nil
}

// askAutomatic queues a finding nobody asked about. covered = false: the
// organization's policy keeps it from the model, now. responsible, cause:
// Queue.AskAutomatic.
func (s *AITriageService) askAutomatic(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, delay time.Duration, responsible shared.ID, cause string) (run shared.ID, covered bool, err error) {
	if s.queue == nil {
		return shared.ID{}, false, errNoQueue
	}
	switch err := s.bulkPolicy(ctx, tenantID, f, nil); {
	case errors.Is(err, ErrPolicyRestricted):
		return shared.ID{}, false, nil
	case err != nil:
		return shared.ID{}, false, err
	}
	connection, _, err := s.connectionOf(ctx, tenantID)
	if err != nil {
		return shared.ID{}, false, err
	}
	run, err = s.queue.AskAutomatic(ctx, tenantID, f.ID(), connection, delay, responsible, cause)
	if err == nil && !run.IsZero() {
		s.wake()
	}
	return run, true, err
}

func (s *AITriageService) wake() {
	if s.wakeQueue != nil {
		s.wakeQueue()
	}
}

// fillFromMarks queues findings that found no room before. A mark ends only when
// the finding is queued, or automatic triage does not cover it any more.
func (s *AITriageService) fillFromMarks(ctx context.Context, limit int) {
	marked, err := s.queue.Marked(ctx, limit)
	if err != nil {
		s.logger.Error("AI triage: marked findings not read", "error", err)
		return
	}
	for _, m := range marked {
		if err := s.fillOne(ctx, m); err != nil {
			s.logger.Error("AI triage: a marked finding stays marked", "error", err, "finding_id", m.Finding.String())
		}
	}
}

func (s *AITriageService) fillOne(ctx context.Context, m aitriagedom.MarkedFinding) error {
	f, err := s.findingRepo.GetByID(ctx, m.Tenant, m.Finding)
	if errors.Is(err, shared.ErrNotFound) {
		return s.queue.Unmark(ctx, m.Tenant, m.Finding)
	}
	if err != nil {
		return err
	}
	covered := !f.Status().IsClosed()
	if covered && m.Responsible.IsZero() { // an automation asked for the other ones
		if covered, err = s.ShouldAutoTriage(ctx, m.Tenant, f.Severity().String()); err != nil {
			return err
		}
	}
	if covered {
		if _, covered, err = s.askAutomatic(ctx, m.Tenant, f, 0, m.Responsible, m.Cause); err != nil {
			if !errors.Is(err, aitriagedom.ErrAutomationLimit) {
				return err
			}
			covered = false // asked often enough since it was marked
		}
	}
	if !covered {
		return s.queue.Unmark(ctx, m.Tenant, m.Finding)
	}
	return nil
}

// =============================================================================
// Taking back, pausing, figures
// =============================================================================

func idsOf(tenantID, findingID string) (t, f shared.ID, err error) {
	if t, err = shared.IDFromString(tenantID); err != nil {
		return t, f, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if f, err = shared.IDFromString(findingID); err != nil {
		return t, f, fmt.Errorf("%w: invalid finding id", shared.ErrValidation)
	}
	return t, f, nil
}

// CancelRequest takes the person's own request for a finding back.
func (s *AITriageService) CancelRequest(ctx context.Context, tenantID, findingID string, person shared.ID) error {
	t, f, err := idsOf(tenantID, findingID)
	if err != nil {
		return err
	}
	if s.queue == nil {
		return shared.ErrNotFound
	}
	if err := s.queue.Withdraw(ctx, t, person, f); err != nil {
		return err
	}
	s.logByPerson(ctx, tenantID, person, audit.ActionAITriageCanceled, map[string]any{keyScope: "own", keyFindingID: findingID})
	s.announceEnded(ctx, t, f)
	return nil
}

// CancelRequests takes everything back the person waits for.
func (s *AITriageService) CancelRequests(ctx context.Context, tenantID string, person shared.ID) (int, error) {
	t, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if s.queue == nil {
		return 0, nil
	}
	n, err := s.queue.WithdrawAll(ctx, t, person)
	if err == nil && n > 0 {
		s.logByPerson(ctx, tenantID, person, audit.ActionAITriageCanceled, map[string]any{keyScope: "all_own", "count": n})
	}
	return n, err
}

// CancelRun ends a waiting run for everybody who waits for it (administrators).
func (s *AITriageService) CancelRun(ctx context.Context, tenantID, findingID string, person shared.ID) error {
	t, f, err := idsOf(tenantID, findingID)
	if err != nil {
		return err
	}
	if s.queue == nil {
		return shared.ErrNotFound
	}
	if err := s.queue.Cancel(ctx, t, f); err != nil {
		return err
	}
	s.logByPerson(ctx, tenantID, person, audit.ActionAITriageCanceled, map[string]any{keyScope: "everybody", keyFindingID: findingID})
	s.announceEnded(ctx, t, f)
	return nil
}

// logByPerson records what a person did to the queue, as theirs.
func (s *AITriageService) logByPerson(ctx context.Context, tenantID string, person shared.ID, action audit.Action, meta map[string]any) {
	if s.auditSvc == nil {
		return
	}
	if err := s.auditSvc.LogEvent(ctx, auditapp.AuditContext{TenantID: tenantID, ActorID: person.String()}, auditapp.AuditEvent{
		Action: action, ResourceType: audit.ResourceTypeAITriage, Result: audit.ResultSuccess, Metadata: meta,
	}); err != nil {
		s.logger.Error("AI triage: not audited", "error", err, "action", action)
	}
}

// announceEnded tells the finding's page when its run ended with a cancel.
func (s *AITriageService) announceEnded(ctx context.Context, tenantID, findingID shared.ID) {
	if r, err := s.triageRepo.GetByFindingID(ctx, tenantID, findingID); err == nil && r.Status() == aitriagedom.TriageStatusFailed {
		metrics.AITriageRunsTotal.WithLabelValues(FailCanceled).Inc()
		s.announceFailure(ctx, tenantID, r.ID())
	}
}

// QueueOverview is what an administrator sees of the AI work.
type QueueOverview struct {
	Paused   bool                      `json:"paused"`
	PausedAt *time.Time                `json:"paused_at,omitempty"`
	Lanes    []aitriagedom.LaneFigures `json:"lanes"`
	// Marked: findings of automatic triage that wait for room in the queue,
	// including hidden ones.
	Marked int `json:"marked"`
	// PlacesUsed is only told for a connection the reader has alone.
	PlacesUsed *int `json:"places_used,omitempty"`
	// Places is the most the connection gets, PlacesNow what it gets now.
	Places    int `json:"places,omitempty"`
	PlacesNow int `json:"places_now,omitempty"`
}

// QueueOf reads an organization's queue.
func (s *AITriageService) QueueOf(ctx context.Context, tenantID string) (*QueueOverview, error) {
	t, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	settings, err := s.loadAISettings(ctx, t)
	if err != nil {
		return nil, err
	}
	settings.Mode = settings.EffectiveMode()
	connection, isShared := llm.ConnectionOf(settings.Mode, tenantID)
	out, err := s.overview(ctx, connection, t, aitriagedom.PauseOrg(t))
	if err != nil || isShared {
		// SECURITY: how much of a shared connection is used shows what others do.
		return out, err
	}
	if p, err := s.llmFactory.CreateProviderForTenant(tenantID, settings); err == nil {
		s.addPlaces(ctx, out, p)
	}
	return out, nil
}

func (s *AITriageService) addPlaces(ctx context.Context, out *QueueOverview, p llm.Provider) {
	if u, ok := llm.UsageOf(ctx, p); ok {
		out.Places, out.PlacesNow, out.PlacesUsed = u.Places, u.Now, &u.Used
	}
}

func (s *AITriageService) overview(ctx context.Context, connection string, tenantID shared.ID, scope string) (*QueueOverview, error) {
	if s.queue == nil {
		return nil, errNoQueue
	}
	at, err := s.queue.PausedSince(ctx, scope)
	if err != nil {
		return nil, err
	}
	fig, err := s.queue.Figures(ctx, connection, tenantID)
	if err != nil {
		return nil, err
	}
	lanes := fig.Lanes
	if lanes == nil {
		lanes = []aitriagedom.LaneFigures{}
	}
	return &QueueOverview{Paused: at != nil, PausedAt: at, Lanes: lanes, Marked: fig.Marked}, nil
}

// SetLimits wires the guard that refuses, and records, a loosening by somebody who
// may only tighten.
func (s *AITriageService) SetLimits(g *ailimitapp.Guard) { s.limits = g }

// PauseQueue stops or continues the AI work of an organization. A run that has
// begun ends. Whoever may only tighten pauses it and does not continue it.
func (s *AITriageService) PauseQueue(ctx context.Context, tenantID string, person shared.ID, on bool, may ailimit.Authority) error {
	t, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if s.queue == nil {
		return errNoQueue
	}
	actx := auditapp.AuditContext{TenantID: tenantID, ActorID: person.String()}
	if err := s.limits.Check(ctx, actx, may, ailimitapp.SettingQueue, ailimit.Queue{Paused: !on}, ailimit.Queue{Paused: on}); err != nil {
		return err
	}
	changed, err := s.queue.SetPaused(ctx, aitriagedom.PauseOrg(t), t, person, on)
	if err != nil || !changed {
		return err
	}
	action := audit.ActionAIQueueContinued
	if on {
		action = audit.ActionAIQueuePaused
	}
	s.logByPerson(ctx, tenantID, person, action, nil)
	if !on {
		s.wake()
	}
	return nil
}
