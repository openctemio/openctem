package auth_test

// Whom a stricter two-factor rule touches, against the real stores: the
// number shown before saving, the list in Members and what the entry check
// refuses must name the same people. docs/specs/stricter-two-factor-rule.md.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type peopleHarness struct {
	t        *testing.T
	db       *sql.DB
	auth     *auth.AuthService
	orgs     *tenant.TenantService
	tenants  *postgres.TenantRepository
	sessions *postgres.SessionRepository
	homes    homeOwners
}

// homeOwners answers which organization holds a domain.
type homeOwners map[string]shared.ID

func (h homeOwners) OwnerOfDomain(_ context.Context, d string) (shared.ID, bool, error) {
	id, ok := h[d]
	return id, ok, nil
}

// trusted accepts sign-ins of every home organization; the home attests that
// its provider asks for a second factor.
type trusted map[shared.ID]bool

func (h trusted) GetPair(_ context.Context, host, home shared.ID) (*orgtrust.Trust, error) {
	if !h[home] {
		return nil, shared.ErrNotFound
	}
	return &orgtrust.Trust{HostTenantID: host, HomeTenantID: home, Status: orgtrust.StatusActive, HomeAttestsMFA: true,
		Settings: orgtrust.Settings{AcceptHomeSSO: true}}, nil
}

func newPeopleHarness(t *testing.T, homes trusted) *peopleHarness {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set to a test database; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := &postgres.DB{DB: sqlDB}
	h := &peopleHarness{t: t, db: sqlDB, tenants: postgres.NewTenantRepository(db), sessions: postgres.NewSessionRepository(sqlDB), homes: homeOwners{}}
	h.auth = auth.NewAuthService(postgres.NewUserRepository(db), h.sessions, postgres.NewRefreshTokenRepository(sqlDB), h.tenants, nil,
		config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!"}, logger.NewNop())
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	roles := accesscontrol.NewRoleService(postgres.NewRoleRepository(db), postgres.NewPermissionRepository(db), logger.NewNop())
	h.auth.SetRoleService(roles)
	h.auth.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
	h.auth.SetMFAFloor(nil, roles)
	access := postgres.NewMFAAccessRepository(db)
	h.auth.SetMFAAccess(access)
	h.auth.SetMFAPeople(access)
	h.auth.SetHomeRealm(homes, h.homes)
	h.orgs = tenant.NewTenantService(h.tenants, logger.NewNop())
	h.orgs.SetFactorAccess(h.auth)
	h.orgs.SetSessionReader(h.sessions)
	return h
}

func (h *peopleHarness) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.db.ExecContext(context.Background(), q, args...); err != nil {
		h.t.Fatalf("%s: %v", q, err)
	}
}

func (h *peopleHarness) org() shared.ID {
	h.t.Helper()
	id := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Example Corp', $2)`, id.String(), "people-"+id.String())
	h.t.Cleanup(func() {
		ctx := context.Background()
		_, _ = h.db.ExecContext(ctx, `DELETE FROM tenant_members WHERE tenant_id = $1`, id.String())
		_, _ = h.db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String())
	})
	return id
}

// who is one member: how the account signs in and what the last sign-in was.
type who struct {
	role     string
	provider string // users.auth_provider, "local" when empty
	password bool
	enrolled bool
	idp      shared.ID // the provider that issued the session
	evidence bool
	social   bool // the session came from a social provider
	home     shared.ID
	domain   string
	status   string // membership status, active when empty
	service  bool
	noAccess string // users.status when not active
}

type member struct {
	id      shared.ID
	session string
}

func (h *peopleHarness) member(org shared.ID, w who) member {
	h.t.Helper()
	ctx := context.Background()
	id := shared.NewID()
	provider, status := w.provider, w.status
	if provider == "" {
		provider = "local"
	}
	if status == "" {
		status = "active"
	}
	var hash any
	if w.password {
		hash = "x"
	}
	if w.service {
		h.exec(`INSERT INTO users (id, email, name, status, auth_provider, email_verified, kind, service_tenant_id)
			VALUES ($1, $2, 'P', 'active', $3, true, 'service', $4)`, id.String(), id.String()+"@example.com", provider, org.String())
	} else {
		h.exec(`INSERT INTO users (id, email, name, status, auth_provider, password_hash, email_verified)
			VALUES ($1, $2, 'P', 'active', $3, $4, true)`, id.String(), id.String()+"@example.com", provider, hash)
	}
	h.t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM user_mfa WHERE user_id = $1`, `DELETE FROM sessions WHERE user_id = $1`,
			`DELETE FROM user_roles WHERE user_id = $1`, `DELETE FROM tenant_members WHERE user_id = $1`, `DELETE FROM users WHERE id = $1`} {
			_, _ = h.db.ExecContext(context.Background(), q, id.String())
		}
	})
	role := w.role
	if role == "" {
		role = "member"
	}
	ms, err := tenantdom.NewMembership(id, org, tenantdom.Role(role), nil)
	if role == "owner" {
		ms, err = tenantdom.NewOwnerMembership(id, org)
	}
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.tenants.CreateMembership(ctx, ms); err != nil {
		h.t.Fatalf("create membership: %v", err)
	}
	if !w.home.IsZero() {
		h.exec(`UPDATE tenant_members SET kind = 'external', home_tenant_id = $3, home_domain = $4 WHERE user_id = $1 AND tenant_id = $2`,
			id.String(), org.String(), w.home.String(), w.domain)
	}
	if w.enrolled {
		h.exec(`INSERT INTO user_mfa (user_id, secret_encrypted, enabled, enabled_at) VALUES ($1, 'x', true, NOW())`, id.String())
	}
	s, err := session.New(id, uuid.NewString(), "198.51.100.1", "test", time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	if w.social || !w.idp.IsZero() {
		s.SetAuthMethod(session.AuthMethodSSO)
		if !w.idp.IsZero() {
			s.SetIDPTenant(w.idp)
		}
		s.SetMFAEvidence(w.evidence)
	}
	if err := h.sessions.Create(ctx, s); err != nil {
		h.t.Fatal(err)
	}
	if status != "active" {
		h.exec(`UPDATE tenant_members SET status = $3 WHERE user_id = $1 AND tenant_id = $2`, id.String(), org.String(), status)
	}
	if w.noAccess != "" {
		h.exec(`UPDATE users SET status = $2 WHERE id = $1`, id.String(), w.noAccess)
	}
	return member{id: id, session: s.ID().String()}
}

// store saves the rule past every check, as an earlier save left it.
func (h *peopleHarness) store(org shared.ID, security string) {
	h.t.Helper()
	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{security}', $2::jsonb) WHERE id = $1`, org.String(), security)
}

func (h *peopleHarness) rule(org shared.ID) tenantdom.SecuritySettings {
	h.t.Helper()
	t, err := h.tenants.GetByID(context.Background(), org)
	if err != nil {
		h.t.Fatal(err)
	}
	return t.TypedSettings().Security
}

func (h *peopleHarness) count(org shared.ID, in tenant.UpdateSecuritySettingsInput) tenantdom.TwoFactorPeople {
	h.t.Helper()
	n, err := h.orgs.TwoFactorPeople(context.Background(), org, in)
	if err != nil || n == nil {
		h.t.Fatalf("count: %+v, %v", n, err)
	}
	return *n
}

func (h *peopleHarness) listed(org shared.ID, rule string, proof *bool) []string {
	h.t.Helper()
	res, err := h.orgs.SearchMembersWithUserInfo(context.Background(), org.String(), tenantdom.MemberSearchFilters{
		TwoFactor: tenantdom.MemberTwoFactorToDo, TwoFactorRule: rule, TwoFactorProviderProof: proof, Limit: 100})
	if err != nil {
		h.t.Fatal(err)
	}
	ids := make([]string, 0, len(res.Members))
	for _, m := range res.Members {
		ids = append(ids, m.UserID.String())
	}
	if res.Total != len(ids) {
		h.t.Errorf("total %d, %d listed", res.Total, len(ids))
	}
	slices.Sort(ids)
	return ids
}

func names(people map[string]member, ids []string) []string {
	out := []string{}
	for name, m := range people {
		if slices.Contains(ids, m.id.String()) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func ptr[T any](v T) *T { return &v }

func TestTwoFactorPeople_CountListAndEntryAgree(t *testing.T) {
	homes := trusted{}
	h := newPeopleHarness(t, homes)
	org, other, home := h.org(), h.org(), h.org()
	homes[home] = true
	h.homes["home.example.com"] = home

	people := map[string]member{
		"owner, own factor":            h.member(org, who{role: "owner", password: true, enrolled: true}),
		"administrator":                h.member(org, who{role: "admin", password: true}),
		"password":                     h.member(org, who{password: true}),
		"password, own factor":         h.member(org, who{password: true, enrolled: true}),
		"social":                       h.member(org, who{provider: "google", social: true}),
		"social, own factor":           h.member(org, who{provider: "google", enrolled: true}),
		"own provider":                 h.member(org, who{provider: "oidc", idp: org}),
		"own provider, proven":         h.member(org, who{provider: "oidc", idp: org, evidence: true}),
		"own provider, known as other": h.member(org, who{provider: "google", idp: org}),
		"another provider":             h.member(org, who{provider: "oidc", idp: other}),
		"trusted home":                 h.member(org, who{provider: "oidc", idp: home, home: home, domain: "home.example.com"}),
		// Signed in at the organization that holds the domain now, not at
		// the home of the membership.
		"home moved": h.member(org, who{provider: "oidc", idp: home, home: other, domain: "home.example.com"}),
	}
	uncounted := map[string]member{
		"suspended":         h.member(org, who{password: true, status: "suspended"}),
		"offboarded":        h.member(org, who{password: true, status: "offboarded"}),
		"service account":   h.member(org, who{service: true}),
		"suspended account": h.member(org, who{password: true, noAccess: "suspended"}),
	}
	// Somebody of another organization is in no number and no list.
	h.member(other, who{password: true})

	for _, tc := range []struct {
		name, stored, rule string
		in                 tenant.UpdateSecuritySettingsInput
		want               tenantdom.TwoFactorPeople
		toDo               []string
	}{
		{"everyone", `{"mfa_required": true}`, "everyone", tenant.UpdateSecuritySettingsInput{MFARequired: ptr(true)},
			tenantdom.TwoFactorPeople{Covered: 12, SetUp: 4, ByProvider: 3, ToDo: 5, Cannot: 2},
			[]string{"administrator", "another provider", "home moved", "password", "social"}},
		{"everyone, the provider must prove it", `{"mfa_required": true, "sso_require_mfa_evidence": true}`, "everyone",
			tenant.UpdateSecuritySettingsInput{MFARequired: ptr(true), SSORequireMFAEvidence: ptr(true)},
			tenantdom.TwoFactorPeople{Covered: 12, SetUp: 4, ByProvider: 1, ToDo: 7, Cannot: 2},
			[]string{"administrator", "another provider", "home moved", "own provider", "own provider, known as other", "password", "social"}},
		{"administrators", `{"mfa_required_for_admins": true}`, "admins", tenant.UpdateSecuritySettingsInput{MFARequired: ptr(false), MFARequiredForAdmins: ptr(true)},
			tenantdom.TwoFactorPeople{Covered: 2, SetUp: 1, ToDo: 1}, []string{"administrator"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.store(org, `{}`)
			if got := h.count(org, tc.in); got != tc.want {
				t.Errorf("count %+v, want %+v", got, tc.want)
			}
			listed := h.listed(org, tc.rule, tc.in.SSORequireMFAEvidence)
			if got := names(people, listed); !slices.Equal(got, tc.toDo) || len(listed) != len(tc.toDo) {
				t.Errorf("listed %v (%d), want %v", got, len(listed), tc.toDo)
			}
			if got := names(uncounted, listed); len(got) != 0 {
				t.Errorf("listed %v, want none of them", got)
			}
			// The same people are refused once the rule is stored.
			h.store(org, tc.stored)
			refused := []string{}
			for name, m := range people {
				err := h.auth.CheckEntry(context.Background(), m.session, m.id.String(), org.String())
				var no *auth.EntryRefusal
				if err != nil && !errors.As(err, &no) {
					t.Fatalf("%s: %v", name, err)
				}
				if err != nil {
					refused = append(refused, name)
				}
			}
			slices.Sort(refused)
			if tc.rule == "admins" { // refused for the other provider, not by this rule
				refused = slices.DeleteFunc(refused, func(n string) bool { return n == "another provider" || n == "home moved" })
			}
			if !slices.Equal(refused, tc.toDo) {
				t.Errorf("entry refuses %v, the list names %v", refused, tc.toDo)
			}
		})
	}
}

// While single sign-on is required a password does not open the organization:
// a member who came through its provider is unchanged by the rule.
func TestTwoFactorPeople_RequiredSingleSignOn(t *testing.T) {
	h := newPeopleHarness(t, trusted{})
	org := h.org()
	h.member(org, who{password: true, idp: org})
	in := tenant.UpdateSecuritySettingsInput{MFARequired: ptr(true)}
	if got, want := h.count(org, in), (tenantdom.TwoFactorPeople{Covered: 1, ToDo: 1}); got != want {
		t.Errorf("password still works: %+v, want %+v", got, want)
	}
	h.store(org, `{"sso_enforced": true}`)
	if got, want := h.count(org, in), (tenantdom.TwoFactorPeople{Covered: 1, ByProvider: 1}); got != want {
		t.Errorf("single sign-on required: %+v, want %+v", got, want)
	}
}

// Sessions are deleted when they end. The account stays where it belongs.
func TestTwoFactorPeople_NoSessionLeft(t *testing.T) {
	h := newPeopleHarness(t, trusted{})
	org, other := h.org(), h.org()
	h.member(org, who{provider: "saml", idp: org})
	elsewhere := h.member(org, who{provider: "saml", idp: other})
	h.exec(`INSERT INTO user_identities (user_id, issuer, subject, scope_tenant_id) VALUES ($1, 'https://idp.example.com', $2, $3)`,
		elsewhere.id.String(), elsewhere.id.String(), other.String())
	h.exec(`DELETE FROM sessions WHERE user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1)`, org.String())
	want := tenantdom.TwoFactorPeople{Covered: 2, ByProvider: 1, ToDo: 1, Cannot: 1}
	if got := h.count(org, tenant.UpdateSecuritySettingsInput{MFARequired: ptr(true)}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// The list never opens up: nobody to act is an empty list, and a rule or
// filter nobody knows is an error.
func TestTwoFactorPeople_FilterNeverUnfiltered(t *testing.T) {
	h := newPeopleHarness(t, trusted{})
	org := h.org()
	h.member(org, who{role: "owner", password: true, enrolled: true})
	if got := h.listed(org, "everyone", nil); len(got) != 0 {
		t.Errorf("listed %v, want nobody", got)
	}
	for _, f := range []tenantdom.MemberSearchFilters{{TwoFactor: "all"}, {TwoFactor: "to_do", TwoFactorRule: "nobody"}} {
		if _, err := h.orgs.SearchMembersWithUserInfo(context.Background(), org.String(), f); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%+v: %v, want a validation error", f, err)
		}
	}
	// A service without the means to decide lists nobody.
	blind := tenant.NewTenantService(h.tenants, logger.NewNop())
	res, err := blind.SearchMembersWithUserInfo(context.Background(), org.String(), tenantdom.MemberSearchFilters{TwoFactor: "to_do"})
	if err != nil || res.Total != 0 {
		t.Errorf("without the store: %+v, %v; want nobody", res, err)
	}
}

// An owner without a second factor cannot turn on a rule that shuts them out.
func TestStricterTwoFactor_OwnersOwnFirst(t *testing.T) {
	h := newPeopleHarness(t, trusted{})
	org := h.org()
	h.store(org, `{}`)
	save := func(m member, in tenant.UpdateSecuritySettingsInput) error {
		in.RequesterSessionID = m.session
		_, err := h.orgs.UpdateSecuritySettings(context.Background(), org.String(), in, auditapp.AuditContext{})
		return err
	}
	owner := h.member(org, who{role: "owner", password: true})
	social := h.member(org, who{role: "owner", provider: "google", social: true})
	ready := h.member(org, who{role: "owner", password: true, enrolled: true})
	company := h.member(org, who{role: "owner", provider: "oidc", idp: org})
	strict := []tenant.UpdateSecuritySettingsInput{{MFARequired: ptr(true)}, {MFARequiredForAdmins: ptr(true)}}

	for _, in := range strict {
		for name, m := range map[string]member{"password": owner, "social": social} {
			if err := save(m, in); !errors.Is(err, tenant.ErrSetUpYourTwoFactorFirst) || !errors.Is(err, shared.ErrConflict) {
				t.Errorf("%s: %v, want the refusal", name, err)
			}
			if in.RequesterSessionID = m.session; !h.count(org, in).YouToDo {
				t.Errorf("%s: the count does not say that the owner has to act", name)
			}
		}
		if s := h.rule(org); s.MFARequired || s.MFARequiredForAdmins {
			t.Fatalf("stored %+v after a refusal", s)
		}
		for name, m := range map[string]member{"own factor": ready, "own provider": company} {
			if in.RequesterSessionID = m.session; h.count(org, in).YouToDo {
				t.Errorf("%s: the count says that the owner has to act", name)
			}
		}
	}
	// Other settings are not held back.
	if err := save(owner, tenant.UpdateSecuritySettingsInput{JITRequiresApproval: ptr(true)}); err != nil {
		t.Errorf("another setting: %v", err)
	}
	// Set up in place, the same press saves, and the owner still gets in.
	h.exec(`INSERT INTO user_mfa (user_id, secret_encrypted, enabled, enabled_at) VALUES ($1, 'x', true, NOW())`, owner.id.String())
	if err := save(owner, strict[0]); err != nil {
		t.Fatalf("after setting it up: %v", err)
	}
	if !h.rule(org).MFARequired {
		t.Error("the rule is not stored")
	}
	if err := h.auth.CheckEntry(context.Background(), owner.session, owner.id.String(), org.String()); err != nil {
		t.Errorf("the owner is refused after saving: %v", err)
	}
	// An owner who signs in at the organization's provider meets the rule too.
	if err := save(company, tenant.UpdateSecuritySettingsInput{MFARequired: ptr(false)}); err != nil {
		t.Errorf("weaker again: %v", err)
	}
	if err := save(company, strict[0]); err != nil {
		t.Errorf("own provider: %v", err)
	}
}
