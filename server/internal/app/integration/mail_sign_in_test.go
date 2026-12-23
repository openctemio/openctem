package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/notifier"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	emailpkg "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type failingMail struct {
	notifier.Client
	cause error
}

func (f failingMail) CreateClient(notifier.Config) (notifier.Client, error) { return f, nil }

func (f failingMail) TestConnection(context.Context) (*notifier.SendResult, error) {
	return &notifier.SendResult{Error: "send email: " + f.cause.Error(), Cause: f.cause}, nil
}

// "Send a test email" on an organization's channel says why the sign-in was
// not tried and what the server offers; another failure keeps its answer.
func TestNotificationIntegration_NamesTheSignInProblem(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		code  apierror.Code
		text  string
	}{
		{"other methods only", &emailpkg.SignInMethodError{Offered: []string{"NTLM", "XOAUTH2"}}, "INTEGRATION_EMAIL_SIGN_IN_METHOD", "Offered: NTLM, XOAUTH2."},
		{"no method", &emailpkg.SignInMethodError{}, "INTEGRATION_EMAIL_SIGN_IN_METHOD", "no sign-in"},
		{"no TLS", emailpkg.ErrSignInNeedsTLS, "INTEGRATION_EMAIL_SIGN_IN_NO_TLS", "not encrypted"},
		{"refused", fmt.Errorf("535 5.7.8 refused by mx7.internal"), apierror.CodeIntegrationTestFailed, "test failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intg := newEmailIntegration()
			intg.SetConnected()
			s := &IntegrationService{repo: &relayRepo{intg: intg}, encryptor: crypto.NewNoOpEncryptor(), logger: logger.NewNop(),
				notificationFactory: failingMail{cause: fmt.Errorf("%w: authentication failed: %w", emailpkg.ErrSendFailed, tc.cause)},
				testRateLimitMap:    map[string]time.Time{}}
			if err := s.setEmailCredentials(intg, smtpCredsJSON+`}`, false); err != nil {
				t.Fatal(err)
			}
			if _, err := s.TestNotificationIntegration(context.Background(), intg.ID().String(), intg.TenantID().String()); err != nil {
				t.Fatal(err)
			}
			if intg.Status() != integrationdom.StatusError || intg.StatusCode() != string(tc.code) {
				t.Fatalf("status %s, code %q; want error with %s", intg.Status(), intg.StatusCode(), tc.code)
			}
			if m := intg.StatusMessage(); !strings.Contains(m, tc.text) || strings.Contains(m, "mx7") {
				t.Fatalf("message = %q, want %q and nothing of the server's text", m, tc.text)
			}
		})
	}
}
