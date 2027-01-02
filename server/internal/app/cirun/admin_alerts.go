package cirun

import (
	"context"
	"html"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AdminLister lists a tenant's active owners and administrators.
type AdminLister interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// InAppNotifier delivers an in-app notification to one user.
type InAppNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// AdminAlert is a CI security event every administrator of the tenant must
// see: in-app for each active owner and administrator, and on the tenant's
// notification channels that subscribe to EventType.
type AdminAlert struct {
	EventType string
	Title     string
	Body      string
	// Message is the language-neutral form of Title and Body for the in-app
	// notice (nil leaves the English text only).
	Message     *notificationdom.Message
	Severity    string
	URL         string
	Aggregate   string
	AggregateID *shared.ID
	Metadata    map[string]any
	// Email also emails every administrator (when the alerter has a mailer),
	// with EmailLink, the absolute link to the page to act on.
	Email     bool
	EmailLink string
	// ListMerge adds the alert to the person's unread notice about the same
	// thing (notificationdom.NotificationParams).
	ListMerge notificationdom.ListMerge
}

// breakGlassAlert is a break-glass event (created or used): high severity,
// on the ci.break_glass channel event.
func breakGlassAlert(a AdminAlert) AdminAlert {
	a.EventType, a.Severity = string(integration.EventTypeCIBreakGlass), notificationdom.SeverityHigh
	return a
}

// newGroupAlert is a project of a GitLab group not seen before asking under an
// all-projects configuration: medium severity, on the ci.new_repository_group
// channel event.
func newGroupAlert(a AdminAlert) AdminAlert {
	a.EventType, a.Severity = string(integration.EventTypeCINewRepositoryGroup), notificationdom.SeverityMedium
	return a
}

// gateReopenedAlert is a decision reopening a merge request a serious
// finding blocked, or the circuit breaker pausing one person's reopens:
// high severity, on the ci.gate_reopened channel event.
func gateReopenedAlert(a AdminAlert) AdminAlert {
	a.EventType, a.Severity = string(integration.EventTypeCIGateReopened), notificationdom.SeverityHigh
	return a
}

// AdminAlerter sends AdminAlerts. Best effort: the action it reports already
// happened and is audited.
type AdminAlerter interface {
	AlertAdmins(ctx context.Context, tenantID shared.ID, a AdminAlert)
}

// AdminEmails lists the e-mail addresses of a tenant's active owners and
// administrators.
type AdminEmails interface {
	ActiveAdminEmails(ctx context.Context, tenantID shared.ID) ([]string, error)
}

// AdminMailer sends an HTML e-mail through the tenant's own sender or the
// platform's (*auth.EmailService).
type AdminMailer interface {
	SendReport(ctx context.Context, tenantID string, to []string, subject, htmlBody string) error
}

// AdminAlerts is the AdminAlerter over the member list, the in-app
// notifications and the notification outbox. Any of them may be nil.
type AdminAlerts struct {
	admins AdminLister
	inApp  InAppNotifier
	outbox Notifier
	emails AdminEmails
	mailer AdminMailer
	owners RepositoryOwners
	// readers tells who can receive a repository alert.
	readers NoticeRecipients
	log     *logger.Logger
}

// SetOwners lets a repository alert reach the repository's primary owner.
func (n *AdminAlerts) SetOwners(o RepositoryOwners) { n.owners = o }

// SetReaders lets a repository alert skip people who cannot receive it and
// go to the next ones.
func (n *AdminAlerts) SetReaders(r NoticeRecipients) { n.readers = r }

// SetEmail lets an alert that asks for it (AdminAlert.Email) also reach the
// administrators by e-mail.
func (n *AdminAlerts) SetEmail(e AdminEmails, m AdminMailer) { n.emails, n.mailer = e, m }

// NewAdminAlerts creates the alerter.
func NewAdminAlerts(admins AdminLister, inApp InAppNotifier, ob Notifier, log *logger.Logger) *AdminAlerts {
	if log == nil {
		log = logger.NewNop()
	}
	return &AdminAlerts{admins: admins, inApp: inApp, outbox: ob, log: log.With("component", "ci-admin-alerts")}
}

// AlertAdmins notifies every active owner and administrator in-app and
// enqueues the event for the tenant's channels.
func (n *AdminAlerts) AlertAdmins(ctx context.Context, tenantID shared.ID, a AdminAlert) {
	n.notifyPeople(ctx, tenantID, n.adminIDs(ctx, tenantID), a)
	if a.Email {
		n.emailAdmins(ctx, tenantID, a)
	}
	n.enqueue(ctx, tenantID, a)
}

// adminIDs lists the active owners and administrators; none when the list
// cannot be read or there is no in-app notifier to reach them.
func (n *AdminAlerts) adminIDs(ctx context.Context, tenantID shared.ID) []shared.ID {
	if n.admins == nil || n.inApp == nil {
		return nil
	}
	ids, err := n.admins.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		n.log.Warn("ci admin alert: list administrators", "error", logger.SanitizeError(err))
	}
	return ids
}

// notifyPeople sends the alert in-app to each of ids.
func (n *AdminAlerts) notifyPeople(ctx context.Context, tenantID shared.ID, ids []shared.ID, a AdminAlert) {
	if n.inApp == nil {
		return
	}
	for _, id := range ids {
		uid := id
		if err := n.inApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeCISecurity, Title: a.Title, Body: a.Body, Message: a.Message,
			Severity: a.Severity, ResourceType: a.Aggregate, ResourceID: a.AggregateID, URL: a.URL, ListMerge: a.ListMerge,
		}); err != nil {
			n.log.Warn("ci admin alert: in-app notification", "error", logger.SanitizeError(err))
		}
	}
}

// enqueue puts the alert on the tenant's channels that subscribe to it.
func (n *AdminAlerts) enqueue(ctx context.Context, tenantID shared.ID, a AdminAlert) {
	if n.outbox == nil {
		return
	}
	var aggID *uuid.UUID
	if a.AggregateID != nil {
		if id, err := uuid.Parse(a.AggregateID.String()); err == nil {
			aggID = &id
		}
	}
	if err := n.outbox.Enqueue(ctx, outbox.EnqueueParams{TenantID: tenantID, EventType: a.EventType,
		AggregateType: a.Aggregate, AggregateID: aggID, Title: a.Title, Body: a.Body, Severity: a.Severity,
		URL: a.URL, Metadata: a.Metadata}); err != nil {
		n.log.Warn("ci admin alert: enqueue", "event_type", a.EventType, "error", logger.SanitizeError(err))
	}
}

// emailAdmins e-mails the alert to every active owner and administrator,
// asynchronously: the event it reports already happened and is audited.
func (n *AdminAlerts) emailAdmins(ctx context.Context, tenantID shared.ID, a AdminAlert) {
	if n.emails == nil || n.mailer == nil {
		return
	}
	to, err := n.emails.ActiveAdminEmails(ctx, tenantID)
	if err != nil {
		n.log.Warn("ci admin alert: list administrator e-mails", "error", logger.SanitizeError(err))
		return
	}
	if len(to) == 0 {
		return
	}
	body := "<p>" + html.EscapeString(a.Body) + "</p>"
	if a.EmailLink != "" {
		body += `<p><a href="` + html.EscapeString(a.EmailLink) + `">` + html.EscapeString(a.EmailLink) + "</a></p>"
	}
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	safego.Go(n.log, "mail_ci_admin_alert", func() {
		defer cancel()
		// One message per administrator: a shared To list would show every
		// administrator's address to the others, and one bad address would
		// fail the whole send.
		for _, addr := range to {
			if err := n.mailer.SendReport(bg, tenantID.String(), []string{addr}, a.Title, body); err != nil {
				n.log.Warn("ci admin alert: e-mail not sent", "error", logger.SanitizeError(err))
			}
		}
	})
}

// adminActorParam is how a notice names the person who acted: their e-mail, or the
// message for "an administrator" when there is none.
func adminActorParam(email string) any {
	if email == "" {
		return notificationdom.Msg("ci.someone.administrator")
	}
	return email
}
