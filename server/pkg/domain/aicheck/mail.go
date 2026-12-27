package aicheck

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Event is what a check is e-mailed for.
type Event string

// The events: each leaves a check without work until a person acts, or ends it.
const (
	MailTrial  Event = "trial_waits"
	MailStill  Event = "stands_still"
	MailBudget Event = "budget"
	MailAway   Event = "model_away"
	MailDone   Event = "done"
)

// Mail is an e-mail that waits: one for each occurrence of an event.
type Mail struct {
	Tenant, Check shared.ID
	// Person is who the check runs for.
	Person     shared.ID
	Event      Event
	Why        Held
	Occurrence string
	Since      time.Time
}

// Mails keeps which e-mails were sent.
type Mails interface {
	// MailsDue lists what waits at now. It is read from the checks themselves, so
	// nothing is lost when a worker stops.
	MailsDue(ctx context.Context, now time.Time) ([]Mail, error)
	// TakeMail reserves one try; false: another worker has it, or it is settled.
	TakeMail(ctx context.Context, m Mail, now time.Time) (bool, error)
	// CloseMail settles it: sent, or not to be sent to this person.
	CloseMail(ctx context.Context, m Mail, sent bool) error
}
