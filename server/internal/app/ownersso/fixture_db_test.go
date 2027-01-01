package ownersso_test

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	directoryX   = "11111111-2222-4333-8444-555555555555"
	oktaOrg      = "https://example.okta.com"
	secretMarker = "SEALED-CLIENT-SECRET-7f3a"
	goodCode     = "123456"
	appURL       = "https://app.example.com"
)

// world is the database with the stores the service runs on.
type world struct {
	t   *testing.T
	ctx context.Context
	sql *sql.DB
	db  *postgres.DB

	proofs *fakeProofs
	setup  *fakeSetup
	// setupKey is the stored switch the turn-on transaction reads here.
	setupKey   string
	rec        *recorder
	tester     *fakeTester
	admissions *fakeAdmissions
}

func newWorld(t *testing.T) *world {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	return &world{
		t: t, ctx: context.Background(), sql: sqlDB, db: &postgres.DB{DB: sqlDB},
		proofs: &fakeProofs{method: authapp.StepUpTOTP},
		setup:  &fakeSetup{},
		// Its own key: another package of the run turns the real one off.
		setupKey: "test.organization_setup." + shared.NewID().String(),
		rec:      &recorder{},

		tester:     &fakeTester{},
		admissions: &fakeAdmissions{},
	}
}

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if _, err := w.sql.ExecContext(w.ctx, query, args...); err != nil {
		w.t.Fatalf("%s: %v", query, err)
	}
}

func (w *world) count(query string, args ...any) int {
	w.t.Helper()
	var n int
	if err := w.sql.QueryRowContext(w.ctx, query, args...).Scan(&n); err != nil {
		w.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (w *world) store() ownersso.Store {
	return postgres.NewSSODisconnectRepository(w.db).ReadSetupFrom(w.setupKey)
}

func (w *world) service(store ownersso.Store, change ...func(*ownersso.Deps)) *ownersso.Service {
	deps := ownersso.Deps{
		Store:           store,
		Usage:           postgres.NewConnectionUsageRepository(w.db),
		Proofs:          w.proofs,
		Setup:           w.setup,
		Locks:           postgres.NewSSOLockRepository(w.db),
		Sessions:        w.rec,
		Sockets:         w.rec,
		Owners:          w.rec,
		OrganizationLog: w.rec,
		Notices:         w.rec,
		Drafts:          postgres.NewSSODraftRepository(w.db),
		TurnOns:         postgres.NewSSOTurnOnRepository(w.db).ReadSetupFrom(w.setupKey),
		Tester:          w.tester,
		Sealer:          fakeSealer{},
		Admissions:      w.admissions,
		AppURL:          appURL,
	}
	for _, c := range change {
		c(&deps)
	}
	return ownersso.NewService(deps, logger.NewNop())
}

// organization inserts an organization; it is removed with the test.
func (w *world) organization(label string) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		id.String(), label, strings.ToLower(label)+"-"+id.String()[24:])
	w.t.Cleanup(func() {
		_, _ = w.sql.ExecContext(context.Background(), `DELETE FROM audit_logs WHERE tenant_id = $1`, id.String())
		_, _ = w.sql.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
	})
	return id
}

func (w *world) require(tenantID shared.ID) {
	w.t.Helper()
	w.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{security}',
		COALESCE(settings->'security', '{}'::jsonb) || '{"sso_enforced": true}'::jsonb) WHERE id = $1`, tenantID.String())
}

// user inserts an account; password is its stored hash, empty for none.
func (w *world) user(password string) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, $3, NULLIF($4, ''))`,
		id.String(), "own-sso-"+id.String()+"@example.test", "u", password)
	w.t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM audit_logs WHERE actor_id = $1`,
			`DELETE FROM refresh_tokens WHERE user_id = $1`,
			`DELETE FROM sessions WHERE user_id = $1`,
			`DELETE FROM user_identities WHERE user_id = $1`,
			`DELETE FROM user_mfa WHERE user_id = $1`,
			`DELETE FROM tenant_members WHERE user_id = $1`,
			`DELETE FROM users WHERE id = $1`,
		} {
			_, _ = w.sql.ExecContext(context.Background(), q, id.String())
		}
	})
	return id
}

func (w *world) join(userID, tenantID shared.ID, role string) {
	w.t.Helper()
	w.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`,
		userID.String(), tenantID.String(), role)
}

// entra inserts a Microsoft connection of the organization.
func (w *world) entra(tenantID shared.ID, directory string, on bool) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO tenant_identity_providers
		(id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, allowed_domains, is_active)
		VALUES ($1, $2, 'entra_id', $3, 'client-id', $4, $5, '{example.com}', $6)`,
		id.String(), tenantID.String(), "Microsoft "+id.String()[30:], secretMarker, directory, on)
	return id
}

// okta inserts an Okta connection of the organization; an organization has one
// connection per provider, so this is its second one.
func (w *world) okta(tenantID shared.ID, on bool) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO tenant_identity_providers
		(id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, allowed_domains, is_active)
		VALUES ($1, $2, 'okta', $3, 'client-id', $4, $5, '{example.com}', $6)`,
		id.String(), tenantID.String(), "Okta "+id.String()[30:], secretMarker, oktaOrg, on)
	return id
}

func entraIssuer(directory string) string {
	return "https://login.microsoftonline.com/" + strings.ToLower(directory) + "/v2.0"
}

// identity records that the account signed in through the issuer in the
// organization.
func (w *world) identity(userID shared.ID, issuer string) {
	w.t.Helper()
	w.exec(`INSERT INTO user_identities (user_id, issuer, subject, source)
		VALUES ($1, $2, $3, 'sso')`,
		userID.String(), issuer, shared.NewID().String())
}

func (w *world) connectionExists(id shared.ID) bool {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM tenant_identity_providers WHERE id = $1`, id.String()) == 1
}

// session inserts an open session; idp and connection are zero for a sign-in
// that came from no identity provider of an organization.
func (w *world) session(userID shared.ID, method string, idp, connection shared.ID) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	var idpArg, connArg any
	if !idp.IsZero() {
		idpArg = idp.String()
	}
	if !connection.IsZero() {
		connArg = connection.String()
	}
	w.exec(`INSERT INTO sessions (id, user_id, access_token_hash, expires_at, auth_method, idp_tenant_id, idp_connection_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id.String(), userID.String(), "hash-"+id.String(), time.Now().Add(time.Hour), method, idpArg, connArg)
	return id
}

func (w *world) alive(sessionID shared.ID) bool {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM sessions WHERE id = $1 AND status = 'active'`, sessionID.String()) == 1
}

// owner is an owner of the organization acting from a browser session.
func (w *world) owner(tenantID shared.ID) ownersso.Actor {
	w.t.Helper()
	u := w.user("hash")
	w.join(u, tenantID, "owner")
	sid := w.session(u, "password", shared.ID{}, shared.ID{})
	return ownersso.Actor{TenantID: tenantID, UserID: u, SessionID: sid.String(), Owner: true}
}

func audit(a ownersso.Actor) auditapp.AuditContext {
	return auditapp.AuditContext{TenantID: a.TenantID.String(), ActorID: a.UserID.String(), ActorEmail: "owner@example.test", SessionID: a.SessionID}
}

func code() authapp.StepUpProof { return authapp.StepUpProof{TOTP: goodCode} }

type fakeProofs struct {
	mu     sync.Mutex
	method authapp.StepUpMethod
	calls  int
	// add, when set, is an owner of a company sign-in who adds the
	// authenticator they already have; it runs as the code is accepted.
	add    func()
	asked  []string // the organizations the method was asked for
	judged []string // the organizations a proof was judged for
}

func (p *fakeProofs) StepUpMethodFor(_ context.Context, _, tenantID string) (authapp.StepUpMethod, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, tenantID)
	return p.method, nil
}

func (p *fakeProofs) StepUp(_ context.Context, actx auditapp.AuditContext, _, _ string, proof authapp.StepUpProof) (time.Time, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.judged = append(p.judged, actx.TenantID)
	switch {
	case proof.TOTP == "" && proof.Password == "":
		return time.Time{}, authapp.ErrStepUpRequired
	case proof.TOTP != goodCode:
		return time.Time{}, authapp.ErrStepUpFailed
	}
	return time.Now(), nil
}

func (p *fakeProofs) CompanySetupFor(context.Context, string, string, string) (*authapp.CompanySetup, error) {
	if p.add != nil {
		return &authapp.CompanySetup{}, nil
	}
	return nil, nil
}

func (*fakeProofs) SignInConnection(context.Context, string, string) (shared.ID, shared.ID, error) {
	return shared.ID{}, shared.ID{}, nil
}

func (*fakeProofs) AnotherOwnerHasCode(context.Context, string, string) (bool, error) {
	return false, nil
}

func (p *fakeProofs) EnableMFAWithProof(context.Context, auditapp.AuditContext, string, string, authapp.SetupProof, string, string) ([]string, bool, error) {
	if p.add != nil {
		p.add()
		return nil, true, nil
	}
	return nil, false, authapp.ErrMFANotSupported
}

func (p *fakeProofs) used() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

type fakeSetup struct{ err error }

func (s *fakeSetup) RequireOwnerSetup(context.Context) error { return s.err }

// recorder keeps what the service did after a change.
type recorder struct {
	mu       sync.Mutex
	revoked  []string
	sockets  []string
	notices  []authapp.ConnectionChange
	waiting  []authapp.DraftNotice
	sentBack []authapp.DraftNotice
	events   []auditapp.AuditEvent
	deadCtxs int
}

func (r *recorder) note(ctx context.Context) {
	if ctx.Err() != nil {
		r.deadCtxs++
	}
}

func (r *recorder) DraftWaiting(ctx context.Context, n authapp.DraftNotice) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(ctx)
	r.waiting = append(r.waiting, n)
}

func (r *recorder) DraftSentBack(ctx context.Context, n authapp.DraftNotice) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(ctx)
	r.sentBack = append(r.sentBack, n)
}

func (r *recorder) SessionsRevoked(ctx context.Context, ids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(ctx)
	r.revoked = append(r.revoked, ids...)
}

func (r *recorder) RevokeOrganization(ctx context.Context, tenantID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(ctx)
	r.sockets = append(r.sockets, tenantID)
}

func (r *recorder) ConnectionChanged(ctx context.Context, c authapp.ConnectionChange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(ctx)
	r.notices = append(r.notices, c)
}

func (r *recorder) LogEvent(ctx context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(ctx)
	r.events = append(r.events, e)
	return nil
}
