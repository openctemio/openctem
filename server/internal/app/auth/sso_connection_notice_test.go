package auth

import (
	"context"
	"errors"
	"strings"
	"testing"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// failingInApp refuses the first notice and keeps the rest.
type failingInApp struct {
	capturedInApp
	tried int
}

func (f *failingInApp) Notify(ctx context.Context, p notificationdom.NotificationParams) error {
	f.tried++
	if f.tried == 1 {
		return errors.New("no delivery")
	}
	return f.capturedInApp.Notify(ctx, p)
}

type connectionMail struct {
	waiting []string
	SSOChangeMailer
	to    []string
	names []string
}

func (m *connectionMail) NotifySSODraftWaiting(_ context.Context, _, email, _, _, _, _ string) {
	m.waiting = append(m.waiting, email)
}

func (m *connectionMail) NotifySSOConnectionChanged(_ context.Context, _, email, _, _ string, c ConnectionChange) {
	m.to = append(m.to, email)
	m.names = append(m.names, c.Name)
}

// Every owner is told, the one who made the change too: a stolen session must
// not be able to change the sign-in unseen.
func TestConnectionChanged_TellsEveryOwner(t *testing.T) {
	owners := []ssochange.OwnerContact{
		{UserID: shared.NewID(), Email: "linh@example.com", Name: "Linh"},
		{UserID: shared.NewID(), Email: "minh@example.com", Name: "Minh"},
		{UserID: shared.NewID(), Name: "No address"},
	}
	inApp, mail := &failingInApp{}, &connectionMail{}
	svc := &SSOChangeService{owners: msgSSOOwners{list: owners}, inApp: inApp, mailer: mail, logger: logger.NewNop()}
	tenantID := shared.NewID()

	actions := map[ConnectionAction]bool{ConnectionAdded: true, ConnectionChanged: true, ConnectionTurnedOn: true, ConnectionTurnedOff: true, ConnectionRemoved: true}
	for action := range actions {
		inApp.tried, inApp.got, mail.to, mail.names = 0, nil, nil, nil
		svc.ConnectionChanged(context.Background(), ConnectionChange{
			TenantID: tenantID, Action: action, Provider: "entra_id", Name: "Corp sign-in", ActorEmail: "linh@example.com",
		})
		if inApp.tried != 3 || len(inApp.got) != 2 {
			t.Fatalf("%s: tried %d in-app notices, delivered %d; one failure must not stop the others", action, inApp.tried, len(inApp.got))
		}
		if strings.Join(mail.to, ",") != "linh@example.com,minh@example.com" {
			t.Errorf("%s: mailed %v", action, mail.to)
		}
		if strings.Join(mail.names, ",") != "Corp sign-in,Corp sign-in" {
			t.Errorf("%s: mails name %v", action, mail.names)
		}
		for _, n := range inApp.got {
			if n.TenantID != tenantID || n.Audience != notificationdom.AudienceUser || n.AudienceID == nil {
				t.Errorf("%s: addressed to %+v", action, n)
			}
			if n.Message == nil || n.Message.Code != "sso.connection_changed" || n.Message.Validate() != nil {
				t.Fatalf("%s: message %+v", action, n.Message)
			}
			if a, ok := n.Message.Params["action"].(*notificationdom.Message); !ok || a.Code != "sso.connection."+string(action) {
				t.Errorf("%s: says %+v", action, n.Message.Params["action"])
			}
			for _, want := range []string{"Corp sign-in", "linh@example.com"} {
				if !strings.Contains(n.Body, want) {
					t.Errorf("%s: %q does not say %q", action, n.Body, want)
				}
			}
		}
	}

	inApp.tried, inApp.got = 0, nil
	svc.ConnectionChanged(context.Background(), ConnectionChange{TenantID: tenantID, Action: ConnectionRemoved, Provider: "saml", ByPlatform: true})
	if len(inApp.got) != 2 {
		t.Fatalf("delivered %d", len(inApp.got))
	}
	if who, ok := inApp.got[0].Message.Params["actor"].(*notificationdom.Message); !ok || who.Code != "sso.platform_admin" {
		t.Errorf("actor %+v, want a platform administrator", inApp.got[0].Message.Params["actor"])
	}
}

type fullMail struct {
	SSOChangeMailer
	got map[string]ConnectionChange
}

func (m *fullMail) NotifySSODraftWaiting(context.Context, string, string, string, string, string, string) {
}

func (m *fullMail) NotifySSOConnectionChanged(_ context.Context, _, email, _, _ string, c ConnectionChange) {
	m.got[email] = c
}

// Turned off by the platform: the owners learn why, and only an owner who can
// really get in with a password is told so.
func TestConnectionChanged_SaysWhyAndHowToGetIn(t *testing.T) {
	owners := []ssochange.OwnerContact{
		{UserID: shared.NewID(), Email: "linh@example.com", CanUsePassword: true},
		{UserID: shared.NewID(), Email: "minh@example.com"},
	}
	for _, tc := range []struct {
		change ConnectionChange
		code   string
		says   []string
	}{
		{ConnectionChange{Action: ConnectionStopped, Provider: "entra_id", Name: "Corp", Reason: "directory taken over", Locked: true},
			"sso.connection.stopped_locked", []string{"Corp", "turned off", "locked", "directory taken over", "a platform administrator"}},
		{ConnectionChange{Action: ConnectionStopped, Provider: "saml", Reason: "short stop"},
			"sso.connection.stopped", []string{"SAML", "turned off", "short stop"}},
		{ConnectionChange{Action: ConnectionUnlocked, Reason: "directory is safe"},
			"sso.connection.unlocked", []string{"unlocked", "directory is safe"}},
		{ConnectionChange{Action: ConnectionsLocked, Reason: "directory taken over"},
			"sso.connection.locked", []string{"locked", "directory taken over", "a platform administrator"}},
	} {
		inApp, mail := &capturedInApp{}, &fullMail{got: map[string]ConnectionChange{}}
		svc := &SSOChangeService{owners: msgSSOOwners{list: owners}, inApp: inApp, mailer: mail, logger: logger.NewNop()}
		tc.change.TenantID, tc.change.ByPlatform = shared.NewID(), true
		svc.ConnectionChanged(context.Background(), tc.change)
		if len(inApp.got) != 2 || len(mail.got) != 2 {
			t.Fatalf("%s: %d notices, %d mails", tc.code, len(inApp.got), len(mail.got))
		}
		n := inApp.got[0]
		if a, ok := n.Message.Params["action"].(*notificationdom.Message); !ok || a.Code != tc.code || n.Message.Validate() != nil {
			t.Errorf("%s: message %+v", tc.code, n.Message)
		}
		for _, want := range tc.says {
			if !strings.Contains(n.Body, want) {
				t.Errorf("%s: %q does not say %q", tc.code, n.Body, want)
			}
		}
		if !mail.got["linh@example.com"].CanUsePassword || mail.got["minh@example.com"].CanUsePassword {
			t.Errorf("%s: the way in is not each owner's own: %+v", tc.code, mail.got)
		}
	}
}
