// Package ailimit refuses a change that loosens an AI setting to whoever may
// only tighten it (docs/specs/ai-rights.md, R7).
package ailimit

import (
	"context"
	"fmt"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ErrLoosening refuses a loosening to whoever may only tighten.
var ErrLoosening = fmt.Errorf("%w: only an owner or administrator can turn this on or raise it", shared.ErrForbidden)

// The five settings, as the audit names them.
const (
	SettingAutoTriage = "auto_triage"
	SettingUseCases   = "use_cases"
	SettingAutonomy   = "autonomy"
	SettingAssistant  = "assistant"
	SettingQueue      = "queue"
)

const (
	// window is how long refusals of one person for one setting are one entry.
	window = time.Minute
	// writeWithin bounds writing one entry.
	writeWithin = 10 * time.Second
)

// Auditor records what was refused.
type Auditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

type refusal struct{ tenant, person, setting string }

type refused struct {
	first auditapp.AuditContext
	count int
}

// Guard refuses loosenings and records them, one entry a person, setting and
// minute with how often it was tried. A nil Guard refuses all the same.
type Guard struct {
	audit  Auditor
	logger *logger.Logger
	after  func(time.Duration, func()) // time.AfterFunc

	mu   sync.Mutex
	open map[refusal]*refused
}

// NewGuard creates the guard.
func NewGuard(auditor Auditor, log *logger.Logger) *Guard {
	return &Guard{
		audit: auditor, logger: log.With("service", "ai-limit"), open: map[refusal]*refused{},
		after: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
	}
}

// Check lets a change pass that its person may make: any for an owner or
// administrator, else one that only tightens. actx names the organization.
func (g *Guard) Check(ctx context.Context, actx auditapp.AuditContext, may ailimit.Authority, setting string, before, after any) error {
	if may == ailimit.MayLoosen || ailimit.OnlyTightens(before, after) {
		return nil
	}
	if g != nil {
		g.note(ctx, actx, setting)
	}
	return ErrLoosening
}

func (g *Guard) note(ctx context.Context, actx auditapp.AuditContext, setting string) {
	key := refusal{actx.TenantID, actx.ActorID, setting}
	g.mu.Lock()
	defer g.mu.Unlock()
	if r := g.open[key]; r != nil {
		r.count++
		return
	}
	g.open[key] = &refused{first: actx, count: 1}
	// The entry waits for the end of the minute; the log has the first at once.
	g.logger.Warn("loosening an AI setting refused", "tenant_id", key.tenant, "user_id", key.person, "setting", setting)
	late := context.WithoutCancel(ctx) // the entry is written after the request
	g.after(window, func() { g.write(late, key) })
}

func (g *Guard) write(ctx context.Context, key refusal) {
	g.mu.Lock()
	r := g.open[key]
	delete(g.open, key)
	g.mu.Unlock()
	if r == nil || g.audit == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, writeWithin)
	defer cancel()
	event := auditapp.NewDeniedEvent(audit.ActionAILooseningRefused, audit.ResourceTypeTenant, key.tenant, "only owners and administrators can loosen AI settings").
		WithMessage("Turning on or raising an AI setting was refused").
		WithMetadata("setting", key.setting).
		WithMetadata("attempts", r.count).
		WithSeverity(audit.SeverityMedium)
	if err := g.audit.LogEvent(ctx, r.first, event); err != nil {
		g.logger.Error("refused loosening not recorded", "error", err, "setting", key.setting)
	}
}

// Flush writes what is still open: the server stops.
func (g *Guard) Flush(ctx context.Context) {
	if g == nil {
		return
	}
	g.mu.Lock()
	keys := make([]refusal, 0, len(g.open))
	for k := range g.open {
		keys = append(keys, k)
	}
	g.mu.Unlock()
	for _, k := range keys {
		g.write(ctx, k)
	}
}
