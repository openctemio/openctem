package aicheck

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type mailWorld struct {
	due      []aicheckdom.Mail
	taken    int
	closed   []bool
	to       workmail.Recipient
	toErr    error
	may      bool
	mayErr   error
	notReady bool
	sendErr  error
	sent     []workmail.CheckMail
}

func (w *mailWorld) MailsDue(context.Context, time.Time) ([]aicheckdom.Mail, error) {
	return w.due, nil
}
func (w *mailWorld) TakeMail(context.Context, aicheckdom.Mail, time.Time) (bool, error) {
	w.taken++
	return true, nil
}
func (w *mailWorld) CloseMail(_ context.Context, _ aicheckdom.Mail, sent bool) error {
	w.closed = append(w.closed, sent)
	return nil
}
func (w *mailWorld) Recipient(context.Context, workmail.Person) (workmail.Recipient, error) {
	return w.to, w.toErr
}
func (w *mailWorld) CountsAs(context.Context, shared.ID, shared.ID, shared.ID) (aicheckdom.Counts, bool, error) {
	return aicheckdom.Counts{Total: 13000, Answered: 900}, w.may, w.mayErr
}
func (w *mailWorld) Ready(context.Context, shared.ID) bool { return !w.notReady }
func (w *mailWorld) SendCheckMail(_ context.Context, m workmail.CheckMail) error {
	if w.sendErr == nil {
		w.sent = append(w.sent, m)
	}
	return w.sendErr
}

// R35: one e-mail to the person the check runs for, by their own switch and
// rights, and nothing is lost when it cannot be sent now.
func TestMails(t *testing.T) {
	since := time.Now().Add(-time.Hour)
	before, after := since.Add(-time.Hour), since.Add(time.Minute)
	good := workmail.Recipient{Email: "lan@example.com", Organization: "Example", Active: true, WantsMail: true, OnSince: &before}
	with := func(f func(*workmail.Recipient)) workmail.Recipient { r := good; f(&r); return r }
	for name, tc := range map[string]struct {
		w      mailWorld
		taken  int
		closed []bool
		sent   int
	}{
		"sent":                 {mailWorld{to: good, may: true}, 1, []bool{true}, 1},
		"lost access":          {mailWorld{to: good}, 1, []bool{false}, 0},
		"not active":           {mailWorld{to: with(func(r *workmail.Recipient) { r.Active = false }), may: true}, 1, []bool{false}, 0},
		"own switch off":       {mailWorld{to: with(func(r *workmail.Recipient) { r.WantsMail = false }), may: true}, 1, []bool{false}, 0},
		"organization off":     {mailWorld{to: with(func(r *workmail.Recipient) { r.OnSince = nil }), may: true}, 1, []bool{false}, 0},
		"turned on afterwards": {mailWorld{to: with(func(r *workmail.Recipient) { r.OnSince = &after }), may: true}, 1, []bool{false}, 0},
		"such notices muted": {mailWorld{to: with(func(r *workmail.Recipient) {
			r.Prefs = notification.ReconstitutePref(shared.NewID(), shared.NewID(), true, "none", []string{notification.TypeSystemAlert}, "", time.Time{})
		}), may: true}, 1, []bool{false}, 0},
		"access not known":          {mailWorld{to: good, may: true, mayErr: errors.New("db")}, 1, nil, 0},
		"person not read":           {mailWorld{toErr: errors.New("db"), may: true}, 1, nil, 0},
		"the mail server fails":     {mailWorld{to: good, may: true, sendErr: errors.New("connection refused")}, 1, nil, 0},
		"the mailbox is refused":    {mailWorld{to: good, may: true, sendErr: workmail.ErrMailbox}, 1, []bool{false}, 0},
		"no mail server: not taken": {mailWorld{to: good, may: true, notReady: true}, 0, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := tc.w
			m := aicheckdom.Mail{Tenant: shared.NewID(), Check: shared.NewID(), Person: shared.NewID(), Event: aicheckdom.MailStill, Why: aicheckdom.HeldLimit, Since: since}
			w.due = []aicheckdom.Mail{m}
			n, err := NewMails(&w, &w, &w, &w, logger.NewNop()).Run(t.Context(), 10)
			require.NoError(t, err)
			require.Equal(t, tc.sent, n)
			require.Equal(t, tc.taken, w.taken)
			require.Equal(t, tc.closed, w.closed)
			require.Len(t, w.sent, tc.sent)
			if tc.sent == 1 {
				require.Equal(t, workmail.CheckMail{TenantID: m.Tenant, CheckID: m.Check, To: "lan@example.com", Organization: "Example", Event: "stands_still", Reason: "limit", Answered: 900, Total: 13000}, w.sent[0])
			}
		})
	}
}

// One organization's broken mail server takes no time from the others.
func TestMails_OneBrokenServer(t *testing.T) {
	before := time.Now().Add(-time.Hour)
	broken := shared.NewID()
	w := &mailWorld{to: workmail.Recipient{Email: "a@example.com", Active: true, WantsMail: true, OnSince: &before}, may: true, sendErr: errors.New("connection refused")}
	for range 9 {
		w.due = append(w.due, aicheckdom.Mail{Tenant: broken, Check: shared.NewID(), Person: shared.NewID(), Event: aicheckdom.MailDone, Since: time.Now()})
	}
	_, err := NewMails(w, w, w, w, logger.NewNop()).Run(t.Context(), 100)
	require.NoError(t, err)
	require.Equal(t, 3, w.taken)
}

type offModules map[string]bool

func (o offModules) TenantDisabledModules(_ context.Context, tenantID string) map[string]bool {
	return map[string]bool{moduledom.ModuleAITriage: o[tenantID]}
}

// An organization with the module off gets no e-mail about its checks. The mail
// is not taken, so it can still go out when the module is on again.
func TestMails_SkipsTenantWithAITriageOff(t *testing.T) {
	before, on, off := time.Now().Add(-time.Hour), shared.NewID(), shared.NewID()
	w := &mailWorld{to: workmail.Recipient{Email: "a@example.com", Active: true, WantsMail: true, OnSince: &before}, may: true}
	for _, tenant := range []shared.ID{off, on} {
		w.due = append(w.due, aicheckdom.Mail{Tenant: tenant, Check: shared.NewID(), Person: shared.NewID(), Event: aicheckdom.MailDone, Since: time.Now()})
	}
	m := NewMails(w, w, w, w, logger.NewNop())
	m.SetModuleGuard(offModules{off.String(): true})
	n, err := m.Run(t.Context(), 10)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 1, w.taken)
	require.Len(t, w.sent, 1)
	require.Equal(t, on, w.sent[0].TenantID)
}
