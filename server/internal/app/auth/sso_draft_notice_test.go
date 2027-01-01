package auth

import (
	"context"
	"strings"
	"testing"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

func TestDraftNotices(t *testing.T) {
	linh := ssochange.OwnerContact{UserID: shared.NewID(), Email: "linh@example.com", Name: "Linh"}
	minh := ssochange.OwnerContact{UserID: shared.NewID(), Email: "minh@example.com", Name: "Minh"}
	inApp, mail := &failingInApp{}, &connectionMail{}
	svc := &SSOChangeService{owners: msgSSOOwners{list: []ssochange.OwnerContact{linh, minh}}, inApp: inApp, mailer: mail, logger: logger.NewNop()}
	n := DraftNotice{TenantID: shared.NewID(), Provider: "entra_id", PreparedBy: shared.NewID(), PreparedByName: "An", ActorID: minh.UserID}

	svc.DraftWaiting(context.Background(), n)
	// failingInApp refuses the first notice it is given; the mail still goes.
	if inApp.tried != 1 || strings.Join(mail.waiting, ",") != "linh@example.com" {
		t.Fatalf("the tester is told, or an owner is not: tried %d, mailed %v", inApp.tried, mail.waiting)
	}
	inApp.got = nil
	svc.DraftWaiting(context.Background(), n)
	if len(inApp.got) != 1 {
		t.Fatalf("in-app notices: %d", len(inApp.got))
	}
	got := inApp.got[0]
	if got.NotificationType != notificationdom.TypeSSOChangePending || got.URL != weblink.SignInSingleSignOn ||
		got.TenantID != n.TenantID || got.AudienceID == nil || *got.AudienceID != linh.UserID ||
		got.Message == nil || got.Message.Code != "sso.draft_waiting" || got.Message.Validate() != nil {
		t.Fatalf("waiting notice: %+v %+v", got, got.Message)
	}
	for _, want := range []string{"An", "Microsoft"} {
		if !strings.Contains(got.Body, want) {
			t.Errorf("%q does not say %q", got.Body, want)
		}
	}

	inApp.got, mail.waiting = nil, nil
	n.ActorID = linh.UserID
	svc.DraftSentBack(context.Background(), n)
	if len(inApp.got) != 1 || len(mail.waiting) != 0 {
		t.Fatalf("sent back: %d in-app, mail %v", len(inApp.got), mail.waiting)
	}
	got = inApp.got[0]
	if *got.AudienceID != n.PreparedBy || got.Message.Code != "sso.draft_sent_back" || !strings.Contains(got.Body, "Linh") {
		t.Fatalf("sent back notice: %+v", got)
	}
	// A former member is told nothing.
	inApp.got = nil
	n.PreparedByName = ""
	svc.DraftSentBack(context.Background(), n)
	if len(inApp.got) != 0 {
		t.Fatalf("a former member was told: %+v", inApp.got)
	}
}
