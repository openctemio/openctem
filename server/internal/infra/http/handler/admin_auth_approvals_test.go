package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The number of waiting approvals comes with the session check. It is counted
// only for an administrator who can approve, and a failed count never fails
// the session check.
func TestAdminAuthValidateApprovalsWaiting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		role  admin.AdminRole
		err   error
		reads int
		want  int64
	}{
		{"a platform owner", admin.AdminRoleSuperAdmin, nil, 1, 3},
		{"the count fails", admin.AdminRoleSuperAdmin, errors.New("no database"), 1, 0},
		{"a role that cannot approve", admin.AdminRoleOpsAdmin, nil, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			me, err := admin.NewAdminUser("me@op.test", "Me", tc.role, nil)
			if err != nil {
				t.Fatal(err)
			}
			reads := 0
			h := NewAdminAuthHandler(logger.NewNop()).WithApprovals(
				func(_ context.Context, id string, _ time.Time) (int64, float64, error) {
					reads++
					if id != me.ID().String() {
						t.Errorf("counted for %s, want the caller", id)
					}
					return 3, 60, tc.err
				})
			req := httptest.NewRequestWithContext(context.WithValue(context.Background(), middleware.AdminUserKey, me), http.MethodGet, "/api/v1/admin/auth/validate", nil)
			rec := httptest.NewRecorder()
			h.Validate(rec, req)
			var got ValidateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("validate: %d %v", rec.Code, err)
			}
			if got.ApprovalsWaiting != tc.want || reads != tc.reads {
				t.Fatalf("waiting = %d after %d reads, want %d after %d", got.ApprovalsWaiting, reads, tc.want, tc.reads)
			}
		})
	}
}
