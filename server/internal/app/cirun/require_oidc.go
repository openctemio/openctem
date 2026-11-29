package cirun

import (
	"context"
	"fmt"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Settings are a tenant's CI settings.
type Settings struct {
	// RequireOIDC refuses CI results sent with a sensor key: a CI job must
	// prove its identity with its provider's OIDC token. On for every
	// organization created after migration 001120; existing ones opt in.
	RequireOIDC bool `json:"require_oidc"`
	// ReopenOnDecision: a final decision in the platform (a finding marked
	// false positive or duplicate, a risk accepted with an end date, a
	// suppression rule approved) re-judges the blocked pull and merge
	// requests and reopens them without a new push. On by default.
	ReopenOnDecision bool `json:"reopen_on_decision"`
	// ReopenPaused lists the people whose reopens the circuit breaker holds
	// (too many serious reopens in an hour), with how many merge requests
	// wait for an owner to resume them. Read-only here.
	ReopenPaused []cirun.ReopenPause `json:"reopen_paused"`
	// RunnerRelease is the CI runner (openctemio/ci) release the console's
	// pipeline snippets pin: the built-in release, raised by the verified
	// release feed, or the operator's CI_RUNNER_LATEST_VERSION. Read-only,
	// the same for every organization of the instance; "" when the operator
	// turned it off.
	RunnerRelease string `json:"runner_release,omitempty"`
}

// SettingsUpdate changes the CI settings; a nil field keeps its value.
type SettingsUpdate struct {
	RequireOIDC      *bool
	ReopenOnDecision *bool
	// ResumeReopenUserIDs resumes paused people and releases their held
	// reopens. Owners only.
	ResumeReopenUserIDs []shared.ID
}

// MaxResumeReopen bounds the people one settings change resumes.
const MaxResumeReopen = 50

// SettingsStore reads and writes the tenant's CI settings.
type SettingsStore interface {
	CIRequireOIDC(ctx context.Context, tenantID shared.ID) (bool, error)
	SetCIRequireOIDC(ctx context.Context, tenantID shared.ID, require bool) error
}

// GetSettings returns the tenant's CI settings.
func (s *Service) GetSettings(ctx context.Context, tenantID shared.ID) (Settings, error) {
	v, err := s.repo.CIRequireOIDC(ctx, tenantID)
	if err != nil {
		return Settings{}, err
	}
	reopen, err := s.repo.ReopenOnDecision(ctx, tenantID)
	if err != nil {
		return Settings{}, err
	}
	paused, err := s.repo.ReopenPauses(ctx, tenantID)
	if err != nil {
		return Settings{}, err
	}
	return Settings{RequireOIDC: v, ReopenOnDecision: reopen, ReopenPaused: paused,
		RunnerRelease: s.versions().LatestVersion}, nil
}

// UpdateSettings writes the tenant's CI settings (audited). Resuming a
// paused person is for owners only (shared.ErrForbidden otherwise): it
// releases reopens the circuit breaker held because of that person.
func (s *Service) UpdateSettings(ctx context.Context, tenantID shared.ID, in SettingsUpdate, a Actor) (Settings, error) {
	if in.RequireOIDC == nil && in.ReopenOnDecision == nil && len(in.ResumeReopenUserIDs) == 0 {
		return Settings{}, fmt.Errorf("%w: nothing to change", shared.ErrValidation)
	}
	if len(in.ResumeReopenUserIDs) > MaxResumeReopen {
		return Settings{}, fmt.Errorf("%w: at most %d people can be resumed at once", shared.ErrValidation, MaxResumeReopen)
	}
	var owner shared.ID
	if len(in.ResumeReopenUserIDs) > 0 {
		id, err := shared.IDFromString(a.UserID)
		if !a.Owner || err != nil {
			return Settings{}, fmt.Errorf("%w: only an owner can resume reopening merge requests", shared.ErrForbidden)
		}
		owner = id
	}
	cur, err := s.GetSettings(ctx, tenantID)
	if err != nil {
		return Settings{}, err
	}
	if in.RequireOIDC != nil && *in.RequireOIDC != cur.RequireOIDC {
		if err := s.repo.SetCIRequireOIDC(ctx, tenantID, *in.RequireOIDC); err != nil {
			return Settings{}, err
		}
		ev := auditapp.NewSuccessEvent(auditdom.ActionCISettingsUpdated, auditdom.ResourceTypeCISettings, tenantID.String()).
			WithMessage(fmt.Sprintf("CI settings: OIDC required for CI results %t -> %t", cur.RequireOIDC, *in.RequireOIDC)).
			WithMetadata("require_oidc", *in.RequireOIDC).
			WithMetadata("previous_require_oidc", cur.RequireOIDC)
		if !*in.RequireOIDC {
			ev = ev.WithSeverity(auditdom.SeverityHigh)
		}
		s.logAudit(ctx, tenantID, a, ev)
	}
	if in.ReopenOnDecision != nil && *in.ReopenOnDecision != cur.ReopenOnDecision {
		if err := s.repo.SetReopenOnDecision(ctx, tenantID, *in.ReopenOnDecision); err != nil {
			return Settings{}, err
		}
		s.logAudit(ctx, tenantID, a,
			auditapp.NewSuccessEvent(auditdom.ActionCISettingsUpdated, auditdom.ResourceTypeCISettings, tenantID.String()).
				WithSeverity(auditdom.SeverityHigh).
				WithMessage(fmt.Sprintf("CI settings: decisions reopen blocked merge requests %t -> %t", cur.ReopenOnDecision, *in.ReopenOnDecision)).
				WithMetadata("reopen_on_decision", *in.ReopenOnDecision).
				WithMetadata("previous_reopen_on_decision", cur.ReopenOnDecision))
	}
	for _, uid := range in.ResumeReopenUserIDs {
		person := uid
		resumed, released, err := s.repo.ResumeReopen(ctx, tenantID, uid, owner, func(runID shared.ID) durablejob.Job {
			return RejudgeJob(tenantID, RejudgeCauseRelease, runID, person.String(), true)
		})
		if err != nil {
			return Settings{}, err
		}
		if !resumed {
			continue
		}
		// An owner resuming themselves is allowed (the route needs a recent
		// sign-in; a sole owner has nobody else) and audited as critical.
		severity := auditdom.SeverityHigh
		if uid == owner {
			severity = auditdom.SeverityCritical
		}
		s.logAudit(ctx, tenantID, a,
			auditapp.NewSuccessEvent(auditdom.ActionCIReopenResumed, auditdom.ResourceTypeCISettings, uid.String()).
				WithSeverity(severity).
				WithMetadata("self", uid == owner).
				WithMessage(fmt.Sprintf("An owner resumed reopening merge requests for one person: %d held merge request(s) are judged again", released)).
				WithMetadata("user_id", uid.String()).
				WithMetadata("released", released))
	}
	return s.GetSettings(ctx, tenantID)
}

// runnerKeyAuditEvery bounds the refusal audit to one row per sensor per
// period: a CI loop retrying with a refused key cannot fill the audit log.
const runnerKeyAuditEvery = 10 * time.Minute

// maxRunnerKeyAuditMemory bounds the de-duplication map.
const maxRunnerKeyAuditMemory = 10_000

// RunnerKeyPolicy decides whether a sensor key may authenticate a CI
// (one-shot, standalone) sensor: not when its organization requires OIDC for CI.
type RunnerKeyPolicy struct {
	store SettingsStore
	audit Auditor
	log   *logger.Logger
	now   func() time.Time

	mu      sync.Mutex
	audited map[shared.ID]time.Time
}

// NewRunnerKeyPolicy creates the policy. audit may be nil.
func NewRunnerKeyPolicy(store SettingsStore, audit Auditor, log *logger.Logger) *RunnerKeyPolicy {
	if log == nil {
		log = logger.NewNop()
	}
	return &RunnerKeyPolicy{store: store, audit: audit, log: log.With("component", "ci-runner-key-policy"),
		now: time.Now, audited: map[shared.ID]time.Time{}}
}

// Refused reports whether the sensor's request must be refused: a CI
// (one-shot) sensor of an organization that requires OIDC for CI. A setting
// that cannot be read refuses (fail closed). Every other sensor passes
// without a lookup.
func (p *RunnerKeyPolicy) Refused(ctx context.Context, s *sensor.Sensor, clientIP, userAgent string) bool {
	if p == nil || s == nil || s.TenantID == nil || !s.IsOneShot() {
		return false
	}
	require, err := p.store.CIRequireOIDC(ctx, *s.TenantID)
	if err != nil {
		p.log.Warn("ci runner key policy: setting unreadable, refusing", "sensor_id", s.ID.String(),
			"error", logger.SanitizeError(err))
		require = true
	}
	if require {
		p.auditRefusal(ctx, s, clientIP, userAgent)
	}
	return require
}

func (p *RunnerKeyPolicy) auditRefusal(ctx context.Context, s *sensor.Sensor, clientIP, userAgent string) {
	if p.audit == nil {
		return
	}
	now := p.now()
	p.mu.Lock()
	if last, ok := p.audited[s.ID]; ok && now.Sub(last) < runnerKeyAuditEvery {
		p.mu.Unlock()
		return
	}
	if len(p.audited) >= maxRunnerKeyAuditMemory {
		for id, at := range p.audited {
			if now.Sub(at) >= runnerKeyAuditEvery {
				delete(p.audited, id)
			}
		}
		if len(p.audited) >= maxRunnerKeyAuditMemory {
			p.audited = map[shared.ID]time.Time{}
		}
	}
	p.audited[s.ID] = now
	p.mu.Unlock()
	ev := auditapp.NewDeniedEvent(auditdom.ActionCIRunnerKeyRefused, auditdom.ResourceTypeSensor, s.ID.String(),
		"the organization requires OIDC for CI").
		WithResourceName(s.Name).
		WithMessage(fmt.Sprintf("CI sensor %q refused: this organization requires the CI job's OIDC identity, not a sensor key", s.Name)).
		WithMetadata("sensor_type", string(s.Type))
	if err := p.audit.LogEvent(ctx, auditapp.AuditContext{TenantID: s.TenantID.String(), ActorEmail: "sensor:" + s.ID.String(),
		ActorIP: clientIP, UserAgent: userAgent}, ev); err != nil {
		p.log.Warn("ci runner key refusal not audited", "error", logger.SanitizeError(err))
	}
}
