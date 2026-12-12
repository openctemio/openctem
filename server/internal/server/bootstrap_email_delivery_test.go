package server

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type configuredSender struct{ on bool }

func (configuredSender) Send(context.Context, *email.Message) error { return nil }
func (configuredSender) SendTemplate(context.Context, string, email.Template, any) error {
	return nil
}
func (s configuredSender) IsConfigured() bool { return s.on }

// GET /me/bootstrap must say whether this server sends e-mail from the
// services, the same answer as GET /auth/providers. It used to read a local
// auth handler captured before that handler was built (always nil), so the
// app said "this server cannot send email" on a server that sends it.
func TestBootstrapEmailDeliveryDoesNotDependOnHandlerOrder(t *testing.T) {
	svc := &Services{Auth: &auth.AuthService{}, Session: &auth.SessionService{}}
	svc.Email = auth.NewEmailService(configuredSender{on: true}, config.SMTPConfig{}, "OpenCTEM", logger.NewNop())
	boot := bootstrapSession(&config.Config{}, svc, routes.Handlers{}) // LocalAuth not built yet
	if boot.EmailDelivery == nil || !boot.EmailDelivery() {
		t.Fatal("a configured sender must be reported as e-mail delivery")
	}
	svc.Email = auth.NewEmailService(configuredSender{on: false}, config.SMTPConfig{}, "OpenCTEM", logger.NewNop())
	if bootstrapSession(&config.Config{}, svc, routes.Handlers{}).EmailDelivery() {
		t.Fatal("no sender, no e-mail delivery")
	}
	if bootstrapSession(&config.Config{}, &Services{}, routes.Handlers{}).EmailDelivery() {
		t.Fatal("no local auth, no e-mail delivery")
	}
}
