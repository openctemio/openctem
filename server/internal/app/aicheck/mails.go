package aicheck

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MailPeople knows a person's address and switches.
type MailPeople interface {
	Recipient(ctx context.Context, p workmail.Person) (workmail.Recipient, error)
}

// MailRights counts a check as one person sees it. may is false when the person
// could not run it now; an error means not known.
type MailRights interface {
	CountsAs(ctx context.Context, tenant, check, person shared.ID) (n aicheckdom.Counts, may bool, err error)
}

// CheckMailer sends the e-mail of a check.
type CheckMailer interface {
	Ready(ctx context.Context, tenant shared.ID) bool
	SendCheckMail(ctx context.Context, m workmail.CheckMail) error
}

// serverFailures is how often one organization's mail server may fail in a run
// before the run goes on without it.
const serverFailures = 3

// Mails e-mails the person a check runs for when it waits for them, and when it
// is done.
type Mails struct {
	store  aicheckdom.Mails
	people MailPeople
	rights MailRights
	mailer CheckMailer
	log    *logger.Logger

	modules ModuleGuard
}

// ModuleGuard reports the modules an organization has off (*module.ModuleService).
type ModuleGuard interface {
	TenantDisabledModules(ctx context.Context, tenantID string) map[string]bool
}

// SetModuleGuard sends nothing for an organization with the ai_triage module off.
func (s *Mails) SetModuleGuard(g ModuleGuard) { s.modules = g }

// NewMails returns the sender.
func NewMails(store aicheckdom.Mails, people MailPeople, rights MailRights, mailer CheckMailer, log *logger.Logger) *Mails {
	return &Mails{store: store, people: people, rights: rights, mailer: mailer, log: log}
}

// Run sends up to limit e-mails that are due and answers how many were sent.
func (s *Mails) Run(ctx context.Context, limit int) (sent int, err error) {
	due, err := s.store.MailsDue(ctx, time.Now())
	if err != nil {
		return 0, err
	}
	ready, failures := map[shared.ID]bool{}, map[shared.ID]int{}
	for _, m := range due {
		if sent >= limit {
			break
		}
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		on, known := ready[m.Tenant]
		if !known {
			off := s.modules != nil && s.modules.TenantDisabledModules(ctx, m.Tenant.String())[moduledom.ModuleAITriage]
			on = !off && s.mailer.Ready(ctx, m.Tenant)
			ready[m.Tenant] = on
		}
		if !on || failures[m.Tenant] >= serverFailures {
			continue
		}
		ok, err := s.store.TakeMail(ctx, m, time.Now())
		if err != nil {
			return sent, err
		}
		if !ok {
			continue
		}
		did, err := s.send(ctx, m)
		if err != nil {
			// It stays taken and is tried again later.
			failures[m.Tenant]++
			s.log.Warn("AI check e-mail not sent", "check_id", m.Check.String(), "event", string(m.Event), "error", logger.SanitizeError(err))
			continue
		}
		if did {
			sent++
		}
		if err := s.store.CloseMail(ctx, m, did); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// send answers false without an error when this person gets no such e-mail.
func (s *Mails) send(ctx context.Context, m aicheckdom.Mail) (bool, error) {
	to, err := s.people.Recipient(ctx, workmail.Person{TenantID: m.Tenant, UserID: m.Person})
	if err != nil {
		return false, err
	}
	if !to.Active || !to.WantsMail || to.Email == "" || to.OnSince == nil || m.Since.Before(*to.OnSince) || mutes(to.Prefs, m) {
		return false, nil
	}
	n, may, err := s.rights.CountsAs(ctx, m.Tenant, m.Check, m.Person)
	if err != nil || !may {
		return false, err
	}
	err = s.mailer.SendCheckMail(ctx, workmail.CheckMail{
		TenantID: m.Tenant, CheckID: m.Check, To: to.Email, Organization: to.Organization,
		Event: string(m.Event), Reason: string(m.Why), Answered: n.Answered, Total: n.Total,
	})
	if errors.Is(err, workmail.ErrMailbox) {
		return false, nil
	}
	return err == nil, err
}

// mutes answers whether the person turned such notices off, as for the bell.
func mutes(p *notification.Preferences, m aicheckdom.Mail) bool {
	if p == nil {
		return false
	}
	n := News{What: StandsStill, Why: m.Why}
	switch m.Event {
	case aicheckdom.MailTrial:
		n = News{What: TrialWaits}
	case aicheckdom.MailDone:
		n = News{What: Finished}
	}
	w, _ := wordsFor(n)
	return p.IsTypeMuted(notification.TypeSystemAlert) || !p.IsSeverityAllowed(w.severity)
}
