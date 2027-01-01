// Package aiconnection tells the administrators when a model connection starts
// to be refused (no credit, a refused key, a missing model) and when it answers
// again. It hears the outcomes of real calls; it makes none of its own.
//
// SECURITY: a notice about an organization's own connection goes to that
// organization's administrators only; one about the platform's connection goes
// to the platform administrators and names no organization. No text holds an
// address, a key or what the provider answered.
package aiconnection

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// QuietEnds is how long after the last refused call a refusal counts as over
// although no call succeeded: the connection may have been changed or left. A
// refusal after that is told as a new one.
const QuietEnds = 7 * 24 * time.Hour

// NoticeGap is the least time between two refusal notices about one connection,
// so a provider that flaps does not flood anybody.
const NoticeGap = 24 * time.Hour

// settingsPath is where an organization's administrator changes its connection.
const settingsPath = "/settings/ai?tab=provider"

// Store remembers which connections are refused. A nil tenant is the platform's
// connection. model is empty for what concerns the whole connection (credit,
// key) and names the model when only that model is missing.
type Store interface {
	// Refused records a refused call and claims the notice: tell is true for
	// one caller until NotTold gives it back, and never within NoticeGap of the
	// connection's last notice.
	Refused(ctx context.Context, connection, model string, tenantID *shared.ID, reason string, now, quietBefore, noticeBefore time.Time) (tell bool, err error)
	// NotTold gives the claim back: the notice did not reach anybody.
	NotTold(ctx context.Context, connection, model string, tenantID *shared.ID) error
	// Answered ends the refusals of the connection and of the model that
	// answered; told says whether anybody heard of one.
	Answered(ctx context.Context, connection, model string, tenantID *shared.ID, now time.Time) (told bool, err error)
}

// Admins lists an organization's administrators.
type Admins interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// Notifier writes a notice inside the app.
type Notifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// Watch turns outcomes into notices.
type Watch struct {
	store  Store
	admins Admins
	inApp  Notifier
	// platform is asked at every notice: the destinations are built later.
	platform func() adminnotice.Deliverer
	log      *logger.Logger
	now      func() time.Time
}

// NewWatch creates the watch.
func NewWatch(store Store, admins Admins, inApp Notifier, platform func() adminnotice.Deliverer, log *logger.Logger) *Watch {
	return &Watch{store: store, admins: admins, inApp: inApp, platform: platform, log: log.With("service", "ai-connection-watch"), now: time.Now}
}

// Observe takes the outcome of one call.
func (w *Watch) Observe(ctx context.Context, o llm.Outcome) {
	var tenantID *shared.ID
	if o.TenantID != "" {
		id, err := shared.IDFromString(o.TenantID)
		if err != nil {
			return
		}
		tenantID = &id
	}
	if o.Refusal == llm.RefusalNone {
		told, err := w.store.Answered(ctx, o.Connection, o.Model, tenantID, w.now().UTC())
		if err != nil {
			w.log.Warn("clear a refused AI connection", "error", logger.SanitizeError(err))
			return
		}
		if told {
			if err := w.tell(ctx, tenantID, answersAgain); err != nil {
				w.log.Warn("AI connection answers again, notice not delivered", "error", logger.SanitizeError(err))
			}
		}
		return
	}
	text, ok := refusals[o.Refusal]
	if !ok {
		return
	}
	now := w.now().UTC()
	// Only the same model's answer ends a missing model.
	model := ""
	if o.Refusal == llm.RefusalModel {
		model = o.Model
	}
	tell, err := w.store.Refused(ctx, o.Connection, model, tenantID, string(o.Refusal), now, now.Add(-QuietEnds), now.Add(-NoticeGap))
	if err != nil {
		w.log.Warn("record a refused AI connection", "error", logger.SanitizeError(err))
		return
	}
	if !tell {
		return
	}
	if err := w.tell(ctx, tenantID, text); err != nil {
		if !errors.Is(err, adminnotice.ErrNoChannel) {
			w.log.Warn("AI connection refused, notice not delivered; tried again at the next call", "error", logger.SanitizeError(err))
		}
		if err := w.store.NotTold(ctx, o.Connection, model, tenantID); err != nil {
			w.log.Warn("give back the AI connection notice", "error", logger.SanitizeError(err))
		}
	}
}

// notice is the text of one message, for an organization and for the platform.
type notice struct {
	code, title, body string
	severity          string
	platformSubject   string
	platformBody      string
}

var refusals = map[llm.Refusal]notice{
	llm.RefusalCredit: {
		code: "ai.refusing_credit", severity: notificationdom.SeverityHigh,
		title:           "The AI provider reports no credit",
		body:            "AI answers and checks do not run. Add credit with the provider, then ask again.",
		platformSubject: "[WARNING] Platform AI: no credit",
		platformBody:    "The provider of the platform's AI connection reports no credit. AI answers and checks do not run for organizations that use it.",
	},
	llm.RefusalKey: {
		code: "ai.refusing_key", severity: notificationdom.SeverityHigh,
		title:           "The AI provider refuses the key",
		body:            "AI answers and checks do not run. Check the key and account in the AI provider settings.",
		platformSubject: "[WARNING] Platform AI: key refused",
		platformBody:    "The provider of the platform's AI connection refuses the key or the account. AI answers and checks do not run for organizations that use it.",
	},
	llm.RefusalModel: {
		code: "ai.refusing_model", severity: notificationdom.SeverityHigh,
		title:           "The AI model is not available",
		body:            "AI answers and checks do not run. Choose another model in the AI provider settings.",
		platformSubject: "[WARNING] Platform AI: model not available",
		platformBody:    "The model of the platform's AI connection is not available. AI answers and checks do not run for organizations that use it.",
	},
}

var answersAgain = notice{
	code: "ai.answers_again", severity: notificationdom.SeverityLow,
	title:           "The AI provider answers again",
	body:            "AI answers and checks run again.",
	platformSubject: "Platform AI answers again",
	platformBody:    "The platform's AI connection answers again.",
}

// tell delivers n; an error means nobody got it.
func (w *Watch) tell(ctx context.Context, tenantID *shared.ID, n notice) error {
	if tenantID == nil {
		d := w.platform()
		if d == nil {
			return adminnotice.ErrNoChannel
		}
		return d.DeliverAdmins(ctx, n.platformSubject, "<p>"+n.platformBody+"</p>")
	}
	ids, err := w.admins.ActiveAdminIDs(ctx, *tenantID)
	if err != nil {
		return fmt.Errorf("list administrators: %w", err)
	}
	var failed error
	told := 0
	for _, id := range ids {
		uid := id
		if err := w.inApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: *tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeSystemAlert, Severity: n.severity,
			Title: n.title, Body: n.body, Message: notificationdom.Msg(n.code), URL: settingsPath,
		}); err != nil {
			failed = err
			continue
		}
		told++
	}
	if told == 0 && failed != nil {
		return failed
	}
	return nil
}
