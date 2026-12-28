package unit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/keycloak"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// userSyncRepo answers the periodic last-login write as the test says.
type userSyncRepo struct {
	*mockUserRepo
	written *user.User // nil: the write fails
	writes  int
}

func (r *userSyncRepo) UpsertFromKeycloak(context.Context, string, string, string) (*user.User, error) {
	r.writes++
	if r.written == nil {
		return nil, errors.New("the database is read-only")
	}
	return r.written, nil
}

// The last login is written once a day. When that write fails the request goes
// on with the user already read; an account that is not active is refused
// whether the read or the write says so.
func TestUserSync_LastLoginWrite(t *testing.T) {
	const subject = "idp-subject-1"
	account := func(id shared.ID, status user.Status, lastLogin time.Time) *user.User {
		kc := subject
		return user.Reconstitute(id, &kc, "person@example.com", "Person", "", "", status, user.Preferences{},
			&lastLogin, lastLogin, lastLogin, user.AuthProviderOIDC, nil, true, nil, nil, nil, nil, 0, nil)
	}
	id := shared.NewID()
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	for _, tc := range []struct {
		name    string
		read    *user.User
		written *user.User
		want    int
		writes  int
	}{
		{"the write fails, active", account(id, user.StatusActive, old), nil, http.StatusOK, 1},
		{"the write fails, inactive", account(id, user.StatusInactive, old), nil, http.StatusUnauthorized, 1},
		{"the write returns an inactive user", account(id, user.StatusActive, old), account(id, user.StatusSuspended, now), http.StatusUnauthorized, 1},
		{"the write succeeds", account(id, user.StatusActive, old), account(id, user.StatusActive, now), http.StatusOK, 1},
		{"no write due", account(id, user.StatusActive, now), nil, http.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &userSyncRepo{mockUserRepo: newMockUserRepo(), written: tc.written}
			repo.users[id], repo.usersByKcID[subject] = tc.read, tc.read
			var served *user.User
			calls := 0
			h := middleware.UserSync(tenant.NewUserService(repo, logger.NewNop()), logger.NewNop())(
				http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					calls++
					served = middleware.GetLocalUser(r.Context())
				}))
			claims := &keycloak.Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: subject}, Email: "person@example.com", Name: "Person"}
			ctx := context.WithValue(context.Background(), middleware.AuthProviderKey, middleware.AuthProviderOIDC)
			ctx = context.WithValue(ctx, middleware.ClaimsKey, claims)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/me", nil))

			if rec.Code != tc.want || repo.writes != tc.writes {
				t.Fatalf("status %d after %d writes, want %d after %d", rec.Code, repo.writes, tc.want, tc.writes)
			}
			if tc.want != http.StatusOK {
				if calls != 0 {
					t.Error("a refused request reached the handler")
				}
				return
			}
			want := tc.read
			if tc.written != nil {
				want = tc.written
			}
			if calls != 1 || served != want {
				t.Errorf("handler called %d times with user %v, want once with %v", calls, served, want)
			}
		})
	}
}
