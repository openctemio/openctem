package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The session answer says until when this session's step-up window is open, so
// the console leaves the code field out only while the API really accepts a
// request without one (study 915, section 9, test 8).
func TestAdminMe_StepUpUntil(t *testing.T) {
	me, err := admin.NewAdminUser("me@op.test", "Me", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }

	validate := func(sess *admin.Session) map[string]any {
		t.Helper()
		ctx := context.WithValue(context.Background(), middleware.AdminUserKey, me)
		if sess != nil {
			ctx = context.WithValue(ctx, middleware.AdminSessionKey, sess)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/admin/auth/validate", nil)
		rec := httptest.NewRecorder()
		NewAdminAuthHandler(logger.NewNop()).Validate(rec, req)
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("validate: %d %v", rec.Code, err)
		}
		return got
	}

	open := at(-time.Minute)
	got, ok := validate(&admin.Session{StepUpAt: open})["step_up_until"].(string)
	if !ok {
		t.Fatal("step_up_until is missing while the window is open")
	}
	until, err := time.Parse(time.RFC3339Nano, got)
	if err != nil || !until.Equal(open.Add(admin.StepUpWindow)) {
		t.Fatalf("step_up_until = %s (%v), want %s", got, err, open.Add(admin.StepUpWindow))
	}

	for name, sess := range map[string]*admin.Session{
		"the window has closed":           {StepUpAt: at(-admin.StepUpWindow - time.Second)},
		"this session never confirmed":    {},
		"a step-up stamped in the future": {StepUpAt: at(time.Hour)},
		"a request without a session row": nil,
	} {
		if v, present := validate(sess)["step_up_until"]; present {
			t.Errorf("%s: step_up_until = %v, want it absent", name, v)
		}
	}
}
