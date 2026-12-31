package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type platformLogSpy struct {
	admin.AuditLogRepository
	actions []string
	limited bool
}

func (s *platformLogSpy) Create(ctx context.Context, l *admin.AuditLog) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, s.limited = ctx.Deadline()
	s.actions = append(s.actions, l.Action)
	return nil
}

// The decision is made before it is written down: an owner who closes the page
// at that moment still leaves the entry, and the write has a time limit.
func TestSSOChangeDecision_IsLoggedWhenThePersonLeaves(t *testing.T) {
	spy := &platformLogSpy{}
	h := NewSSOChangeHandler(nil, nil, logger.NewNop())
	h.SetPlatformLog(spy)
	ctx, leave := context.WithCancel(context.Background())
	leave()
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/x", nil)
	c := &ssochange.Change{ID: shared.NewID(), TenantID: shared.NewID()}
	h.logPlatform(r, c, true)
	h.logPlatform(r, c, false)
	if len(spy.actions) != 2 || !spy.limited {
		t.Fatalf("written %v, with a time limit: %v", spy.actions, spy.limited)
	}
}
