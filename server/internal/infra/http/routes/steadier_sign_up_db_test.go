package routes

// Sign-up, sign-in and the request for access answer the same bytes for every
// kind of address, also for unusual names and passwords and for requests at the
// same moment. Over the real routes, the services and a migrated database.
// What the requests cost is compared in the auth package.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/accessrequest"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/authzdoc"
	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/routes/plane"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
)

const (
	steadyKnownPassword = "Known-Horse-Battery-9"
	steadyTypedPassword = "Other-Horse-Battery-9"
)

// steadyAccounts are the kinds of account an address can have: the columns set
// on an ordinary account with a password.
var steadyAccounts = map[string]string{
	"password":             `status = 'active'`,
	"another way only":     `auth_provider = 'microsoft', password_hash = NULL`,
	"no password set":      `password_hash = NULL`,
	"locked":               `failed_login_attempts = 5, locked_until = now() + interval '1 day'`,
	"suspended":            `status = 'suspended'`,
	"address not verified": `email_verified = false`,
}

type steadyStack struct {
	t    *testing.T
	db   *postgres.DB
	mux  http.Handler
	hash string
	n    int
	from struct {
		sync.Mutex
		n int
	}
}

func newSteadyStack(t *testing.T) *steadyStack {
	t.Helper()
	db := &postgres.DB{DB: testdb.PrivateDatabase(t, "steady_answers", "../../../../migrations")}
	hash, err := password.New().Hash(steadyKnownPassword)
	if err != nil {
		t.Fatal(err)
	}
	log := logger.NewNop()
	cfg := oauthTestConfig()
	cfg.Auth = config.AuthConfig{Provider: config.AuthProviderLocal, JWTSecret: "steady-answers-secret-0123456789abcdef", JWTIssuer: "test",
		AccessTokenDuration: time.Minute, RefreshTokenDuration: time.Hour, SessionDuration: time.Hour, PasswordResetDuration: time.Hour,
		EmailVerificationDuration: time.Hour, RequireEmailVerification: true, PasswordMinLength: 8,
		MaxLoginAttempts: 5, LockoutDuration: 15 * time.Minute, MaxActiveSessions: 10}
	users, tenants := postgres.NewUserRepository(db), postgres.NewTenantRepository(db)
	sessions, refresh := postgres.NewSessionRepository(db.DB), postgres.NewRefreshTokenRepository(db.DB)
	local := authapp.NewAuthService(users, sessions, refresh, tenants,
		auditapp.NewAuditService(postgres.NewAuditRepository(db), log), cfg.Auth, log)
	local.SetSignupPolicy(signupdom.Static{Mode: signupdom.ModeSelfService, Accounts: signupdom.AccountsOpen})

	router := infrahttp.NewChiRouter()
	passThrough := func(next http.Handler) http.Handler { return next }
	registerAuthRoutes(router, Handlers{
		LocalAuth: handler.NewLocalAuthHandler(local, authapp.NewSessionService(sessions, refresh, log), nil, cfg.Auth, log),
		AccessRequest: handler.NewAccessRequestHandler(accessrequest.NewService(postgres.NewAccessRequestRepository(db),
			signupdom.Static{Mode: signupdom.ModeAdminOnly, RequestAccess: true}, nil, nil, nil, "https://app.example.com", log), log),
	}, cfg, AuthConfig{Provider: config.AuthProviderLocal}, passThrough, nil, log)
	return &steadyStack{t: t, db: db, hash: hash, mux: router.(interface{ Handler() http.Handler }).Handler()}
}

// address returns a fresh address; every one has the same length.
func (s *steadyStack) address() string {
	s.n++
	return fmt.Sprintf("person%04d@people.example", s.n)
}

func (s *steadyStack) account(columns string) string {
	s.t.Helper()
	to := s.address()
	for _, q := range []string{
		`INSERT INTO users (email, name, auth_provider, password_hash, email_verified) VALUES ($1, 'Person', 'local', '` + s.hash + `', true)`,
		`UPDATE users SET ` + columns + ` WHERE email = $1`,
	} {
		if _, err := s.db.ExecContext(context.Background(), q, to); err != nil {
			s.t.Fatalf("%s: %v", q, err)
		}
	}
	return to
}

// post returns everything a caller sees, with the address taken out. Each
// request comes from a client address of its own.
func (s *steadyStack) post(path, address string, body map[string]string) string {
	answer, _ := s.postWith(path, address, body, nil)
	return answer
}

// postWith is post from a browser that holds cookies; it also returns the
// cookies the answer set.
func (s *steadyStack) postWith(path, address string, body map[string]string, cookies []*http.Cookie) (string, []*http.Cookie) {
	all := map[string]string{"email": address}
	for k, v := range body {
		all[k] = v
	}
	b, _ := json.Marshal(all)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/"+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	s.from.Lock()
	s.from.n++
	req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:4000", s.from.n/250, s.from.n%250+1)
	s.from.Unlock()
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	headers := make([]string, 0, len(rec.Header()))
	for name, values := range rec.Header() {
		switch name {
		case "X-Request-Id", "X-Ratelimit-Reset", "Date":
			continue
		}
		headers = append(headers, name+": "+strings.Join(values, ", "))
	}
	slices.Sort(headers)
	return fmt.Sprintf("%d\n%s\n%s", rec.Code, strings.Join(headers, "\n"), strings.ReplaceAll(rec.Body.String(), address, "<address>")), rec.Result().Cookies()
}

func TestSignUpAnswers_SameForUnusualFields_DB(t *testing.T) {
	s := newSteadyStack(t)
	for name, tc := range map[string]struct {
		status, path string
		body         map[string]string
	}{
		"plain":                   {"201", "register", map[string]string{"name": "Person", "password": steadyTypedPassword}},
		"blank name":              {"201", "register", map[string]string{"name": "  ", "password": steadyTypedPassword}},
		"NUL in the name":         {"400", "register", map[string]string{"name": "a\x00b", "password": steadyTypedPassword}},
		"line break in the name":  {"400", "register", map[string]string{"name": "a\nb", "password": steadyTypedPassword}},
		"accent in two parts":     {"201", "register", map[string]string{"name": "Person", "password": "Other-Horse\u0301-Battery-9"}},
		"password of 72 bytes":    {"201", "register", map[string]string{"name": "Person", "password": "Oth3r-" + strings.Repeat("x", 66)}},
		"password of 73 bytes":    {"400", "register", map[string]string{"name": "Person", "password": "Oth3r-" + strings.Repeat("x", 67)}},
		"sign-in, right password": {"", "login", map[string]string{"password": steadyTypedPassword}},
		"access, NUL in company":  {"400", "access-requests", map[string]string{"company": "a\x00b"}},
		"access, NUL in note":     {"400", "access-requests", map[string]string{"company": "Example", "note": "a\x00b"}},
	} {
		want := s.post(tc.path, s.address(), tc.body)
		if !strings.HasPrefix(want, tc.status) {
			t.Errorf("%s, no account: %s, want %s", name, want, tc.status)
		}
		for kind, columns := range steadyAccounts {
			if got := s.post(tc.path, s.account(columns), tc.body); got != want {
				t.Errorf("%s, %s: the answer tells this address apart:\n%s\n--- no account\n%s", name, kind, got, want)
			}
		}
	}
}

// Past the lock the answer stays the same, also for the right password.
func TestSignInAnswers_PastTheLock_DB(t *testing.T) {
	s := newSteadyStack(t)
	nobody, person := s.address(), s.account(steadyAccounts["password"])
	// Every try comes from an address of its own, so the account's shared count
	// of unknown places is the limit reached: four times that of one place.
	limit := 5 * userdom.SharedSignInFactor
	for i := range limit + 2 {
		typed := map[string]string{"password": steadyTypedPassword}
		if i >= limit {
			typed["password"] = steadyKnownPassword
		}
		want, got := s.post("login", nobody, typed), s.post("login", person, typed)
		if !strings.HasPrefix(want, "401") || got != want {
			t.Errorf("try %d:\n%s\n--- no account\n%s", i+1, got, want)
		}
	}
}

// A browser's cookie tells nothing about an address, and its paused count
// holds through HTTP without a shared store.
func TestSignInAnswers_KnownBrowser_DB(t *testing.T) {
	s := newSteadyStack(t)
	person, other := s.account(steadyAccounts["password"]), s.account(steadyAccounts["password"])
	right := map[string]string{"password": steadyKnownPassword}
	wrong := map[string]string{"password": steadyTypedPassword}
	browser := func(address string) []*http.Cookie {
		t.Helper()
		answer, cookies := s.postWith("login", address, right, nil)
		for _, c := range cookies {
			if strings.HasSuffix(c.Name, "sign_in_device") {
				return []*http.Cookie{c}
			}
		}
		t.Fatalf("no browser cookie after a sign-in: %s", answer)
		return nil
	}
	mine, theirs := browser(person), browser(other)

	// A cookie for another account.
	want, _ := s.postWith("login", s.address(), wrong, theirs)
	if got, _ := s.postWith("login", person, wrong, theirs); got != want || !strings.HasPrefix(want, "401") {
		t.Fatalf("another account's cookie:\n%s\n--- no account\n%s", got, want)
	}

	// Five wrong passwords in the person's browser pause it.
	for range 5 {
		s.postWith("login", person, wrong, mine)
	}
	want, _ = s.postWith("login", s.address(), right, mine)
	got, cookies := s.postWith("login", person, right, mine)
	if got != want || !strings.HasPrefix(got, "401") || len(cookies) != 0 {
		t.Fatalf("the sixth try, right password, paused browser:\n%s\n--- no account\n%s", got, want)
	}
}

func TestSignUpAnswers_AtTheSameMoment_DB(t *testing.T) {
	s := newSteadyStack(t)
	body := map[string]string{"name": "Person", "password": steadyTypedPassword}
	want := s.post("register", s.address(), body)
	for _, address := range []string{s.address(), s.account(steadyAccounts["password"])} {
		var wg sync.WaitGroup
		got := make([]string, 8)
		for i := range got {
			wg.Go(func() { got[i] = s.post("register", address, body) })
		}
		wg.Wait()
		for _, g := range got {
			if g != want {
				t.Errorf("one of several sign-ups at once:\n%s\n--- alone\n%s", g, want)
			}
		}
	}
}

// strangerRoutes are the routes of signing in, signing up and invitations, and,
// for those where a request names an e-mail address, what keeps the answer the
// same for every address. A new route is added here on purpose; one that names
// an address belongs in the comparisons above as well.
var strangerRoutes = map[string]string{
	"POST /api/v1/admin/auth/login":                 "TestRefusedSignIn_*, TestStart_*",
	"POST /api/v1/auth/access-requests":             "TestSignUpAnswers_*, no account is looked up",
	"POST /api/v1/auth/discover":                    "TestDiscover_*, the domain alone decides",
	"POST /api/v1/auth/forgot-password":             "answered before the lookup",
	"POST /api/v1/auth/login":                       "TestSignInAnswers_PastTheLock_DB, TestRefusedSignIn_*",
	"POST /api/v1/auth/oauth/{provider}/callback":   "the provider names it",
	"POST /api/v1/auth/register":                    "TestSignUpAnswers_*",
	"POST /api/v1/auth/resend-verification":         "answered before the lookup",
	"POST /api/v1/auth/reset-password":              "only together with the token of a link",
	"POST /api/v1/auth/saml/{connection}/acs":       "the identity provider names it",
	"POST /api/v1/auth/saml/{connection}/test":      "the identity provider names it, the result goes to the administrator",
	"GET /api/v1/auth/sso-test/{provider}/callback": "the identity provider names it, the result goes to the administrator",
	"POST /api/v1/auth/sso/{provider}/callback":     "the identity provider names it",

	"DELETE /api/v1/admin/auth/elevate":                    "",
	"POST /api/v1/admin/auth/elevate":                      "",
	"GET /api/v1/admin/auth/factors":                       "",
	"GET /api/v1/admin/auth/idp":                           "",
	"POST /api/v1/admin/auth/idp/callback":                 "",
	"POST /api/v1/admin/auth/idp/start":                    "",
	"POST /api/v1/admin/auth/logout":                       "",
	"POST /api/v1/admin/auth/mfa":                          "",
	"POST /api/v1/admin/auth/password":                     "",
	"POST /api/v1/admin/auth/recovery":                     "",
	"POST /api/v1/admin/auth/recovery-codes":               "",
	"POST /api/v1/admin/auth/step-up/webauthn":             "",
	"POST /api/v1/admin/auth/step-up/webauthn/options":     "",
	"GET /api/v1/admin/auth/validate":                      "",
	"POST /api/v1/admin/auth/webauthn/credentials":         "",
	"POST /api/v1/admin/auth/webauthn/credentials/options": "",
	"DELETE /api/v1/admin/auth/webauthn/credentials/{id}":  "",
	"PATCH /api/v1/admin/auth/webauthn/credentials/{id}":   "",
	"POST /api/v1/admin/auth/webauthn/session":             "",
	"POST /api/v1/admin/auth/webauthn/session/options":     "",
	"POST /api/v1/auth/access-requests/confirm":            "",
	"POST /api/v1/auth/account-token":                      "",
	"POST /api/v1/auth/backchannel-logout":                 "",
	"POST /api/v1/auth/create-first-team":                  "",
	"GET /api/v1/auth/info":                                "",
	"POST /api/v1/auth/logout":                             "",
	"POST /api/v1/auth/mfa/enroll/confirm":                 "",
	"POST /api/v1/auth/mfa/enroll/session":                 "",
	"POST /api/v1/auth/mfa/enroll/start":                   "",
	"POST /api/v1/auth/mfa/verify":                         "",
	"GET /api/v1/auth/oauth/{provider}/authorize":          "",
	"POST /api/v1/auth/onboarding/accept":                  "",
	"POST /api/v1/auth/onboarding/decline":                 "",
	"POST /api/v1/auth/onboarding/options":                 "",
	"POST /api/v1/auth/organization-deletion/cancel":       "",
	"GET /api/v1/auth/providers":                           "",
	"POST /api/v1/auth/refresh":                            "",
	"GET /api/v1/auth/saml/{connection}/login":             "",
	"POST /api/v1/auth/saml/{connection}/login":            "",
	"GET /api/v1/auth/saml/{connection}/metadata":          "",
	"POST /api/v1/auth/sso-test/{provider}":                "",
	"GET /api/v1/auth/sso/providers":                       "",
	"GET /api/v1/auth/sso/{provider}/authorize":            "",
	"GET /api/v1/auth/step-up":                             "",
	"POST /api/v1/auth/step-up":                            "",
	"POST /api/v1/auth/token":                              "",
	"POST /api/v1/auth/verify-email":                       "",
	"POST /api/v1/invitations/accept":                      "",
	"POST /api/v1/invitations/accept-with-refresh":         "",
	"POST /api/v1/invitations/decline":                     "",
	"POST /api/v1/invitations/lookup":                      "",
	"GET /api/v1/invitations/{token}":                      "",
	"POST /api/v1/invitations/{token}/accept":              "",
	"POST /api/v1/invitations/{token}/accept-with-refresh": "",
	"POST /api/v1/invitations/{token}/decline":             "",
	"GET /api/v1/invitations/{token}/preview":              "",
}

func TestStrangerRoutes_AreListed(t *testing.T) {
	all, err := authzdoc.ParseRoutes("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range all {
		rule, ok := plane.Of(r.Path)
		if !ok || rule.Plane != plane.Auth && !strings.HasPrefix(r.Path, "/api/v1/admin/auth/") {
			continue
		}
		seen[r.Key()] = true
		if _, listed := strangerRoutes[r.Key()]; !listed {
			t.Errorf("%s is not listed: can a request name an e-mail address?", r.Key())
		}
	}
	for key := range strangerRoutes {
		if !seen[key] {
			t.Errorf("%s is listed but not registered", key)
		}
	}
}
