// Package workmail e-mails people about their own work
// (server/docs/specs/personal-email.md): what was assigned to them, decided
// for them, verified or rejected, and what is due.
//
// Threat model: an e-mail leaves the product, so it says only what happened
// and how often, with links that need a sign-in; never a title, a CVE, an
// asset, a severity, a comment or a reason. Who may open each item is decided
// again when the e-mail is sent, and who is still responsible for it; a check
// that fails sends nothing now and is made again. The
// queue holds ids only. Flooding someone is bounded by one e-mail per
// MinInterval and MaxPerDay for each person and organization.
package workmail

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Kind is what happened, in the words of the person it concerns.
type Kind string

// The events that are e-mailed.
const (
	KindAssigned       Kind = "assigned"
	KindRequestDecided Kind = "request_decided"
	KindFixVerified    Kind = "fix_verified"
	KindFixRejected    Kind = "fix_rejected"
	KindRegressed      Kind = "regressed"
	KindDueSoon        Kind = "due_soon"
	KindOverdue        Kind = "overdue"
)

// Kinds is every kind, in the order an e-mail lists them.
var Kinds = []Kind{
	KindOverdue, KindDueSoon, KindAssigned, KindRegressed, KindFixRejected, KindFixVerified, KindRequestDecided,
}

// Limits of what one person gets from one organization.
const (
	// Hold collects events that happen together into one e-mail.
	Hold = 5 * time.Minute
	// MinInterval is the shortest time between two e-mails to one person.
	MinInterval = 30 * time.Minute
	// MaxPerDay bounds the e-mails to one person in 24 hours.
	MaxPerDay = 8
	// MaxAge drops an event that waited longer.
	MaxAge = 72 * time.Hour
	// MaxLinks is how many items one e-mail links; the rest is a number.
	MaxLinks = 10
	// maxAttempts is how often an item is tried when the mail server or a
	// check fails.
	maxAttempts = 3
	// maxFailures is how often in a row an organization's mail server may fail
	// in one run (connection, sign-in, sender) before the run goes on without
	// it. A refused mailbox is no failure of the server.
	maxFailures = 3
	// undoTimeout bounds giving entries back, also after the run was canceled.
	undoTimeout = 5 * time.Second
	// keepDone is how long a handled row stays.
	keepDone = 7 * 24 * time.Hour
	// dueEvery is how often the deadlines are read.
	dueEvery = 10 * time.Minute
)

// Event is something that happened to items of one organization.
type Event struct {
	TenantID shared.ID
	Kind     Kind
	Item     participation.ItemKind
	ItemIDs  []shared.ID
	// UserIDs and GroupID are who it concerns (a team is read when queued).
	UserIDs []shared.ID
	GroupID *shared.ID
	// ActorID did it and is never told.
	ActorID *shared.ID
	// Type and Severity are what the person's notification preferences
	// filter on.
	Type     string
	Severity string
}

// Entry is one queued event for one person.
type Entry struct {
	ID        shared.ID
	Kind      Kind
	Item      participation.ItemKind
	ItemID    shared.ID
	Type      string
	Severity  string
	CreatedAt time.Time
}

// Person is one member of one organization.
type Person struct {
	TenantID, UserID shared.ID
}

// Recipient is where a person's e-mail goes. Active is false for a suspended
// or expired membership or a disabled account.
type Recipient struct {
	Email, Organization string
	Active              bool
	// OnSince is when the organization turned personal e-mail on; nil: off.
	OnSince *time.Time
	// WantsMail is the person's own switch.
	WantsMail bool
	Prefs     *notification.Preferences
}

// Store keeps the queue (*postgres.WorkMailRepository).
type Store interface {
	Enqueue(ctx context.Context, ev Event) error
	// Waiting lists the organizations with an entry that waited for Hold.
	Waiting(ctx context.Context, now time.Time) ([]shared.ID, error)
	// Due lists people of these organizations whose oldest entry waited for
	// Hold and who may get an e-mail now under the limits.
	Due(ctx context.Context, now time.Time, organizations []shared.ID, limit int) ([]Person, error)
	// Take reserves one e-mail for p and hands out their waiting entries; ok
	// is false when another worker has them or the limits say no. Taken
	// entries are never handed out again unless Return gives them back.
	Take(ctx context.Context, p Person, now time.Time) (send shared.ID, entries []Entry, ok bool, err error)
	// Release cancels the reservation of an e-mail that was not needed.
	Release(ctx context.Context, p Person, send shared.ID) error
	// Return cancels the reservation too and makes entries wait again after a
	// failed check or send, up to maxAttempts times.
	Return(ctx context.Context, p Person, send shared.ID, ids []shared.ID, maxAttempts int) error
	Recipient(ctx context.Context, p Person) (Recipient, error)
	// LeaveOut returns the entries that are no longer worth an e-mail: the
	// finding is held (or hidden as out of scope) or gone, the person read
	// about it since, or it was assigned to them or due and they are not its
	// assignee any more, themselves or through a team.
	LeaveOut(ctx context.Context, p Person, entries []Entry) (map[shared.ID]bool, error)
	// Prune deletes entries handled and e-mails sent before done, and entries
	// that still wait since before waiting.
	Prune(ctx context.Context, done, waiting time.Time) (int64, error)
	// EnqueueDueSoon queues the findings that are due within 3 days, for the
	// organizations with e-mail on: once per person and SLA clock. The SLA
	// pass queues the overdue ones as it announces each breach.
	EnqueueDueSoon(ctx context.Context, now time.Time) (int64, error)
	ReadSettings(ctx context.Context, tenantID shared.ID) (Settings, error)
	// Switch turns it on (from now) or off and answers whether that
	// changed anything; either way the notice is done.
	Switch(ctx context.Context, tenantID shared.ID, on bool, by shared.ID) (changed bool, err error)
	DismissNotice(ctx context.Context, tenantID, by shared.ID) error
}

// Settings is an organization's choice.
type Settings struct {
	Enabled bool `json:"enabled"`
	// Since is when it was turned on: only events after it are e-mailed.
	Since *time.Time `json:"since,omitempty"`
	// Notice: the organization is from before the upgrade and no administrator
	// has turned it on or dismissed the notice yet.
	Notice bool `json:"notice"`
}

// Opener says whether a person can open an item now
// (*participation.Service). An error is "not known", never a no.
type Opener interface {
	CanOpen(ctx context.Context, tenantID shared.ID, item participation.Item, userID shared.ID) (bool, error)
}

// Link is one item of an e-mail.
type Link struct {
	Kind   Kind
	Item   participation.ItemKind
	ItemID shared.ID
}

// Mail is what an e-mail says. It has no field for anything the product knows
// about the item itself.
type Mail struct {
	TenantID     shared.ID
	To           string
	Organization string
	// Counts is how many items each kind has, More how many are not linked.
	Counts map[Kind]int
	Total  int
	Links  []Link
	More   int
}

// Mailer renders and sends one e-mail in the person's language.
type Mailer interface {
	// Ready is false when the organization has no mail server to send with.
	Ready(ctx context.Context, tenantID shared.ID) bool
	// An error wraps ErrMailbox when the server refused only this address.
	SendWorkMail(ctx context.Context, m Mail) error
}

// ErrMailbox: the mail server works, and does not take mail for this address.
var ErrMailbox = errors.New("the mail server refused the address")

// Service queues events and sends the e-mails.
type Service struct {
	store  Store
	opener Opener
	mailer Mailer
	now    func() time.Time
	logger *logger.Logger
	// nextDue is when this worker reads the deadlines again; the queue keeps
	// each notice to one whatever several workers do.
	nextDue time.Time
}

// NewService creates the service.
func NewService(store Store, opener Opener, mailer Mailer, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{store: store, opener: opener, mailer: mailer, now: time.Now, logger: log.With("service", "work-mail")}
}

// ReadSettings answers the organization's choice.
func (s *Service) ReadSettings(ctx context.Context, tenantID shared.ID) (Settings, error) {
	return s.store.ReadSettings(ctx, tenantID)
}

// NoticeDue reports whether the organization's administrators still have to
// decide: one lookup by primary key.
func (s *Service) NoticeDue(ctx context.Context, tenantID shared.ID) (bool, error) {
	set, err := s.store.ReadSettings(ctx, tenantID)
	return set.Notice, err
}

// Switch turns work e-mail on or off for the organization.
func (s *Service) Switch(ctx context.Context, tenantID shared.ID, on bool, by shared.ID) (bool, error) {
	return s.store.Switch(ctx, tenantID, on, by)
}

// DismissNotice hides the administrators' notice without turning it on.
func (s *Service) DismissNotice(ctx context.Context, tenantID, by shared.ID) error {
	return s.store.DismissNotice(ctx, tenantID, by)
}

// Tell queues an event. Best effort: what happened is saved already.
func (s *Service) Tell(ctx context.Context, ev Event) {
	if s == nil || len(ev.ItemIDs) == 0 || (len(ev.UserIDs) == 0 && ev.GroupID == nil) {
		return
	}
	if ev.ActorID != nil {
		ev.UserIDs = slices.DeleteFunc(slices.Clone(ev.UserIDs), func(id shared.ID) bool { return id == *ev.ActorID })
		if len(ev.UserIDs) == 0 && ev.GroupID == nil {
			return
		}
	}
	if err := s.store.Enqueue(ctx, ev); err != nil {
		s.logger.Warn("queue work e-mail", "tenant_id", ev.TenantID.String(), "kind", string(ev.Kind), "error", logger.SanitizeError(err))
	}
}

// Run sends what is due to at most limit people and prunes old rows.
func (s *Service) Run(ctx context.Context, limit int) (int, error) {
	if now := s.now(); !now.Before(s.nextDue) {
		s.nextDue = now.Add(dueEvery)
		if _, err := s.store.EnqueueDueSoon(ctx, now); err != nil {
			return 0, err
		}
	}
	sent, err := s.sendDue(ctx, limit)
	if err != nil {
		return sent, err
	}
	now := s.now()
	_, err = s.store.Prune(ctx, now.Add(-keepDone), now.Add(-MaxAge))
	return sent, err
}

// sendDue e-mails at most limit people of the organizations that have a mail
// server. People of an organization without one, or whose server fails, do
// not take the places of others: they are not selected, or the rest of the
// limit is selected again without them.
func (s *Service) sendDue(ctx context.Context, limit int) (sent int, err error) {
	organizations, err := s.store.Waiting(ctx, s.now())
	if err != nil {
		return 0, err
	}
	organizations = slices.DeleteFunc(organizations, func(id shared.ID) bool { return !s.mailer.Ready(ctx, id) })
	failed := map[shared.ID]int{} // of its mail server, in a row
	for limit > 0 && len(organizations) > 0 {
		people, err := s.store.Due(ctx, s.now(), organizations, limit)
		if err != nil {
			return sent, err
		}
		for _, p := range people {
			if ctx.Err() != nil {
				return sent, ctx.Err()
			}
			if failed[p.TenantID] >= maxFailures {
				continue
			}
			limit--
			ok, err := s.sendTo(ctx, p)
			switch {
			case errors.Is(err, errServer):
				failed[p.TenantID]++
			case errors.Is(err, ErrMailbox):
				failed[p.TenantID] = 0
			case ok:
				failed[p.TenantID] = 0
				sent++
			}
			if err != nil {
				s.logger.Warn("work e-mail", "tenant_id", p.TenantID.String(), "user_id", p.UserID.String(), "error", logger.SanitizeError(err))
			}
		}
		before := len(organizations)
		organizations = slices.DeleteFunc(organizations, func(id shared.ID) bool { return failed[id] >= maxFailures })
		if len(organizations) == before {
			break
		}
	}
	return sent, nil
}

// errServer: the mail server failed, for whoever the e-mail was for.
var errServer = errors.New("the mail server failed")

func (s *Service) sendTo(ctx context.Context, p Person) (bool, error) {
	send, entries, ok, err := s.store.Take(ctx, p, s.now())
	if err != nil || !ok {
		return false, err
	}
	keep, to, err := s.filter(ctx, p, entries)
	if err != nil {
		// What could not be checked is not sent now, and not lost either.
		s.giveBack(ctx, p, send, entries)
		return false, err
	}
	if len(keep) == 0 {
		undo, cancel := undoContext(ctx)
		defer cancel()
		return false, s.store.Release(undo, p, send)
	}
	if err := s.mailer.SendWorkMail(ctx, compose(p, to, keep)); err != nil {
		s.giveBack(ctx, p, send, keep)
		if errors.Is(err, ErrMailbox) {
			return false, err
		}
		return false, fmt.Errorf("%w: %w", errServer, err)
	}
	return true, nil
}

// undoContext is for giving back what Take reserved. It outlives the run: when
// the server stops in the middle of an e-mail, the run is canceled, and the
// entries must wait again all the same.
func undoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), undoTimeout)
}

func (s *Service) giveBack(ctx context.Context, p Person, send shared.ID, entries []Entry) {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	ids := make([]shared.ID, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	if err := s.store.Return(ctx, p, send, ids, maxAttempts); err != nil {
		s.logger.Warn("work e-mail: give entries back", "error", logger.SanitizeError(err))
	}
}

// filter keeps what the person should hear about now. An error means it is
// not known; nothing is decided then.
func (s *Service) filter(ctx context.Context, p Person, entries []Entry) ([]Entry, Recipient, error) {
	to, err := s.store.Recipient(ctx, p)
	if err != nil || !to.Active || !to.WantsMail || to.OnSince == nil || to.Email == "" {
		return nil, to, err
	}
	oldest := s.now().Add(-MaxAge)
	entries = slices.DeleteFunc(slices.Clone(entries), func(e Entry) bool {
		return e.CreatedAt.Before(*to.OnSince) || e.CreatedAt.Before(oldest) ||
			(to.Prefs != nil && (to.Prefs.IsTypeMuted(e.Type) || !to.Prefs.IsSeverityAllowed(e.Severity)))
	})
	if len(entries) == 0 {
		return nil, to, nil
	}
	out, err := s.store.LeaveOut(ctx, p, entries)
	if err != nil {
		return nil, to, err
	}
	may := map[shared.ID]bool{}
	keep := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if out[e.ID] {
			continue
		}
		open, seen := may[e.ItemID]
		if !seen {
			if open, err = s.opener.CanOpen(ctx, p.TenantID, participation.Item{Kind: e.Item, ID: e.ItemID}, p.UserID); err != nil {
				return nil, to, err
			}
			may[e.ItemID] = open
		}
		if open {
			keep = append(keep, e)
		}
	}
	return keep, to, nil
}

// compose counts each (kind, item) once and links the first MaxLinks in the
// order of Kinds.
func compose(p Person, to Recipient, entries []Entry) Mail {
	m := Mail{TenantID: p.TenantID, To: to.Email, Organization: to.Organization, Counts: map[Kind]int{}}
	seen := map[Link]bool{}
	for _, k := range Kinds {
		for _, e := range entries {
			l := Link{Kind: e.Kind, Item: e.Item, ItemID: e.ItemID}
			if e.Kind != k || seen[l] {
				continue
			}
			seen[l] = true
			m.Counts[k]++
			m.Total++
			if len(m.Links) < MaxLinks {
				m.Links = append(m.Links, l)
			}
		}
	}
	m.More = m.Total - len(m.Links)
	return m
}
