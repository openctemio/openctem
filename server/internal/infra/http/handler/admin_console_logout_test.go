package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// logoutConsoleRepo answers only the session lookup of a sign-out.
type logoutConsoleRepo struct {
	admin.ConsoleRepository
	err error
}

func (r logoutConsoleRepo) GetSessionByTokenHash(context.Context, string) (*admin.Session, error) {
	return nil, r.err
}

// A console session the server could not end is not reported as ended: 503,
// and the cookies stay. A session that is already gone counts as signed out.
func TestAdminLogout_FailureIsNotReportedAsSignedOut(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"store down":   {errors.New("db down"), http.StatusServiceUnavailable},
		"already gone": {admin.ErrSessionNotFound, http.StatusNoContent},
	} {
		t.Run(name, func(t *testing.T) {
			svc := adminconsole.NewService(nil, logoutConsoleRepo{err: tc.err}, nil, nil, nil, logger.NewNop())
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/admin/auth/logout", nil)
			req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "token"})
			rec := httptest.NewRecorder()
			NewAdminConsoleHandler(svc, true, logger.NewNop()).Logout(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("expected %d, got %d", tc.status, rec.Code)
			}
			if cleared := len(rec.Result().Cookies()) > 0; cleared != (tc.status == http.StatusNoContent) {
				t.Fatalf("cookies cleared: %v", cleared)
			}
		})
	}
}
