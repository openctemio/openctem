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
	SSOChangeMailer
	to, bodies []string
}

func (m *connectionMail) NotifySSOConnectionChanged(_ context.Context, email, _, _, summary string) {
	m.to = append(m.to, email)
	m.bodies = append(m.bodies, summary)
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
		inApp.tried, inApp.got, mail.to, mail.bodies = 0, nil, nil, nil
		svc.ConnectionChanged(context.Background(), ConnectionChange{
			TenantID: tenantID, Action: action, Provider: "entra_id", Name: "Corp sign-in", ActorEmail: "linh@example.com",
		})
		if inApp.tried != 3 || len(inApp.got) != 2 {
			t.Fatalf("%s: tried %d in-app notices, delivered %d; one failure must not stop the others", action, inApp.tried, len(inApp.got))
		}
		if strings.Join(mail.to, ",") != "linh@example.com,minh@example.com" {
			t.Errorf("%s: mailed %v", action, mail.to)
		}
		for _, body := range mail.bodies {
			if !strings.Contains(body, "Corp sign-in") {
				t.Errorf("%s: mail %q does not name the connection", action, body)
			}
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
