package integration

// Trusted organizations against a real database (RFC-058), as the
// least-privilege app role: the trust is visible only to its two
// organizations, the home accepts, and ending it suspends the host's external
// members homed there (in the host only). Asking answers the same for every
// domain, names the home to the host only once it accepted, is capped per day,
// and tells a home about one host's requests at most once per quiet period.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/audit"
	orgtrustapp "github.com/openctemio/openctem/server/internal/app/orgtrust"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// trustOwners is a mutable domain → holder map.
type trustOwners struct {
	mu sync.Mutex
	m  map[string]shared.ID
}

func newTrustOwners(m map[string]shared.ID) *trustOwners { return &trustOwners{m: m} }

func (o *trustOwners) set(d string, id shared.ID) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.m[d] = id
}

func (o *trustOwners) OwnerOfDomain(_ context.Context, d string) (shared.ID, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	id, ok := o.m[d]
	return id, ok, nil
}

// recordingMembers records every notice and otherwise is the tenant service.
type recordingMembers struct {
	*tenant.TenantService
	mu sync.Mutex
	to []shared.ID
}

func (r *recordingMembers) NotifyAdminsMsg(ctx context.Context, id shared.ID, msg *notificationdom.Message, title, body, severity string) {
	r.mu.Lock()
	r.to = append(r.to, id)
	r.mu.Unlock()
	r.TenantService.NotifyAdminsMsg(ctx, id, msg, title, body, severity)
}

func (r *recordingMembers) noticesTo(id shared.ID) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, x := range r.to {
		if x == id {
			n++
		}
	}
	return n
}

type trustFixture struct {
	db      *sql.DB
	trusts  *postgres.OrgTrustRepository
	tenants *postgres.TenantRepository
	tsvc    *tenant.TenantService
	members *recordingMembers
	owners  *trustOwners
	svc     *orgtrustapp.Service
}

func newTrustFixture(t *testing.T, owners map[string]shared.ID) *trustFixture {
	t.Helper()
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	pdb := &postgres.DB{DB: db}
	tenantRepo := postgres.NewTenantRepository(pdb)
	tsvc := tenant.NewTenantService(tenantRepo, logger.NewNop())
	tsvc.SetLifecycleRepository(postgres.NewMemberLifecycleRepository(pdb))
	f := &trustFixture{
		db: db, trusts: postgres.NewOrgTrustRepository(pdb), tenants: tenantRepo, tsvc: tsvc,
		members: &recordingMembers{TenantService: tsvc}, owners: newTrustOwners(owners),
	}
	auditSvc := audit.NewAuditService(postgres.NewAuditRepository(pdb), logger.NewNop())
	f.svc = orgtrustapp.NewService(f.trusts, f.owners, f.members, auditSvc, logger.NewNop())
	f.svc.SetSideEffectRunner(func(run func()) { run() })
	return f
}

func (f *trustFixture) org(t *testing.T, name string) shared.ID {
	t.Helper()
	id := createTestTenant(t, f.db, name)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = f.db.ExecContext(bg, `DELETE FROM audit_logs WHERE tenant_id = $1`, id.String())
		_, _ = f.db.ExecContext(bg, `DELETE FROM tenant_trusts WHERE host_tenant_id = $1 OR home_tenant_id = $1`, id.String())
		_, _ = f.db.ExecContext(bg, `DELETE FROM tenant_trust_request_log WHERE host_tenant_id = $1 OR home_tenant_id = $1`, id.String())
		_, _ = f.db.ExecContext(bg, `DELETE FROM tenant_members WHERE tenant_id = $1`, id.String())
		cleanupTestData(f.db, id)
	})
	return id
}

func uniqueDomain(label string) string {
	id := strings.ReplaceAll(shared.NewID().String(), "-", "")
	return label + "-" + id[len(id)-16:] + ".example"
}

func TestOrgTrust_LifecycleAndIsolation(t *testing.T) {
	ctx := context.Background()
	f := newTrustFixture(t, map[string]shared.ID{})
	db, trustRepo, tenantRepo, svc := f.db, f.trusts, f.tenants, f.svc

	host := f.org(t, "trust-host")
	home := f.org(t, "trust-home")
	other := f.org(t, "trust-other")
	homeDomain := uniqueDomain("home")
	f.owners.set(homeDomain, home)
	owner := createTestUser(t, db, "owner-"+shared.NewID().String()+"@host.example", "Owner")
	homeOwner := createTestUser(t, db, "owner-"+shared.NewID().String()+"@home.example", "Home owner")
	nam := createTestUser(t, db, "nam-"+shared.NewID().String()+"@home.example", "Nam")
	createTestMembership(t, db, host, owner, "owner")
	createTestMembership(t, db, home, homeOwner, "owner")

	hostCtx := audit.AuditContext{TenantID: host.String(), ActorID: owner.String()}
	homeCtx := audit.AuditContext{TenantID: home.String(), ActorID: homeOwner.String()}

	// Unknown domain: a pending request like any other, seen by nobody else.
	ghost, err := svc.Request(ctx, host, owner, uniqueDomain("nobody"), orgtrust.DefaultSettings(), hostCtx)
	if err != nil || ghost.Trust.HasHome() || ghost.Trust.Status != orgtrust.StatusRequested {
		t.Fatalf("unknown domain: want a pending request with no home, got %+v %v", ghost, err)
	}
	v, err := svc.Request(ctx, host, owner, homeDomain, orgtrust.DefaultSettings(), hostCtx)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, err := svc.Request(ctx, host, owner, homeDomain, orgtrust.DefaultSettings(), hostCtx); !errors.Is(err, orgtrust.ErrExists) {
		t.Fatalf("second request: want ErrExists, got %v", err)
	}
	id := v.Trust.ID

	// A third organization cannot see or act on it.
	if _, err := trustRepo.GetForTenant(ctx, other, id); !errors.Is(err, orgtrust.ErrNotFound) {
		t.Fatalf("other organization must not see the trust, got %v", err)
	}
	if err := svc.Revoke(ctx, other, id, audit.AuditContext{TenantID: other.String()}); !errors.Is(err, orgtrust.ErrNotFound) {
		t.Fatalf("other organization must not end the trust, got %v", err)
	}
	if views, _ := svc.List(ctx, other); len(views) != 0 {
		t.Fatalf("other organization lists nothing, got %+v", views)
	}
	// The host cannot accept its own request; only the home can.
	if _, err := svc.Accept(ctx, host, id, owner, false, hostCtx); !errors.Is(err, orgtrustapp.ErrNotYourSide) {
		t.Fatalf("host accepting: want ErrNotYourSide, got %v", err)
	}
	if _, err := svc.Accept(ctx, host, ghost.Trust.ID, owner, false, hostCtx); !errors.Is(err, orgtrustapp.ErrNotYourSide) {
		t.Fatalf("host accepting a request with no home: want ErrNotYourSide, got %v", err)
	}
	if _, err := svc.Accept(ctx, home, id, homeOwner, true, homeCtx); err != nil {
		t.Fatalf("home accepts: %v", err)
	}
	got, _ := trustRepo.GetPair(ctx, host, home)
	if !got.IsActive() || !got.HomeAttestsMFA || got.HomeDomain != homeDomain {
		t.Fatalf("trust after acceptance: %+v", got)
	}
	// The home cannot change the host's settings.
	if _, err := svc.Update(ctx, home, id, orgtrust.DefaultSettings(), homeCtx); !errors.Is(err, orgtrustapp.ErrNotYourSide) {
		t.Fatalf("home updating: want ErrNotYourSide, got %v", err)
	}
	// The host may change the settings of a request with no home.
	if _, err := svc.Update(ctx, host, ghost.Trust.ID, orgtrust.Settings{MaxRole: orgtrust.MaxRoleViewer}, hostCtx); err != nil {
		t.Fatalf("host updating a request with no home: %v", err)
	}
	views, _ := svc.List(ctx, home)
	if len(views) != 1 || views[0].Direction != "incoming" {
		t.Fatalf("home list: %+v", views)
	}

	// Nam is an external member of the host homed there, and a member of
	// another organization too.
	m, _ := tenantdom.NewMembership(nam, host, tenantdom.RoleViewer, &owner)
	hm := home
	if err := m.Classify(tenantdom.Classification{Kind: tenantdom.MemberKindExternal, HomeTenantID: &hm, Domain: "home.example"}, tenantdom.ExternalAccess{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := tenantRepo.CreateMembership(ctx, m); err != nil {
		t.Fatal(err)
	}
	createTestMembership(t, db, other, nam, "member")

	// The home ends the trust: Nam is suspended in the host only.
	if err := svc.Revoke(ctx, home, id, homeCtx); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	inHost, _ := tenantRepo.GetMembership(ctx, nam, host)
	if !inHost.IsSuspended() || inHost.SuspendedReason() != tenantdom.SuspendedReasonTrustRevoked {
		t.Fatalf("host membership: status=%s reason=%q", inHost.Status(), inHost.SuspendedReason())
	}
	inOther, _ := tenantRepo.GetMembership(ctx, nam, other)
	if !inOther.IsActive() {
		t.Fatal("membership elsewhere must stay active")
	}
	if _, err := trustRepo.GetPair(ctx, host, home); !errors.Is(err, orgtrust.ErrNotFound) {
		t.Fatalf("trust must be gone, got %v", err)
	}
	if err := svc.Revoke(ctx, host, ghost.Trust.ID, hostCtx); err != nil {
		t.Fatalf("host withdraws a request with no home: %v", err)
	}
}

// orgTrustCall runs one trust handler as an owner of tenantID.
func orgTrustCall(t *testing.T, h http.HandlerFunc, method string, tenantID, userID shared.ID, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(context.Background(), method, "/api/v1/organization/trusts", &buf)
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID.String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, userID.String())
	rec := httptest.NewRecorder()
	h(rec, req.WithContext(ctx))
	return rec
}

var (
	trustIDField      = regexp.MustCompile(`"id":"[0-9a-f-]{36}"`)
	trustCreatedField = regexp.MustCompile(`"created_at":"[^"]+"`)
)

// maskTrustBody blanks the two fields that differ between any two requests
// (a new id, the time of the request); everything else must be identical.
func maskTrustBody(b []byte) string {
	s := trustIDField.ReplaceAllString(string(b), `"id":"ID"`)
	return trustCreatedField.ReplaceAllString(s, `"created_at":"T"`)
}

// Two hosts ask for the same domain, once while nobody holds it and once
// while an organization does: the answers, and each host's list, are
// byte-identical but for the id and the time, and neither names the home.
func TestOrgTrust_SameAnswerForEveryDomain(t *testing.T) {
	ctx := context.Background()
	f := newTrustFixture(t, map[string]shared.ID{})
	h := handler.NewOrgTrustHandler(f.svc, logger.NewNop())

	hostA := f.org(t, "trust-same-a")
	hostB := f.org(t, "trust-same-b")
	homeName := "Holder Of The Domain " + shared.NewID().String()[:8]
	home := f.org(t, homeName)
	owner := createTestUser(t, f.db, "owner-"+shared.NewID().String()+"@host.example", "Owner")
	homeOwner := createTestUser(t, f.db, "owner-"+shared.NewID().String()+"@home.example", "Home owner")
	createTestMembership(t, f.db, hostA, owner, "owner")
	createTestMembership(t, f.db, hostB, owner, "owner")
	createTestMembership(t, f.db, home, homeOwner, "owner")

	domain := uniqueDomain("partner")
	body := map[string]any{"home_domain": domain, "max_role": "viewer"}

	unknown := orgTrustCall(t, h.Create, http.MethodPost, hostA, owner, body)
	f.owners.set(domain, home)
	known := orgTrustCall(t, h.Create, http.MethodPost, hostB, owner, body)

	if unknown.Code != http.StatusAccepted || known.Code != http.StatusAccepted {
		t.Fatalf("status: unknown %d, known %d (%s / %s)", unknown.Code, known.Code, unknown.Body, known.Body)
	}
	if unknown.Header().Get("Content-Type") != known.Header().Get("Content-Type") {
		t.Fatalf("content type differs: %q vs %q", unknown.Header().Get("Content-Type"), known.Header().Get("Content-Type"))
	}
	if a, b := maskTrustBody(unknown.Body.Bytes()), maskTrustBody(known.Body.Bytes()); a != b {
		t.Fatalf("answers differ:\nunknown %s\nknown   %s", a, b)
	}
	if !strings.Contains(known.Body.String(), `"organization":""`) || !strings.Contains(known.Body.String(), domain) {
		t.Fatalf("the answer shows the domain asked for and no organization: %s", known.Body)
	}

	listA := orgTrustCall(t, h.List, http.MethodGet, hostA, owner, nil)
	listB := orgTrustCall(t, h.List, http.MethodGet, hostB, owner, nil)
	if listA.Code != http.StatusOK || listB.Code != http.StatusOK {
		t.Fatalf("list status %d %d", listA.Code, listB.Code)
	}
	if a, b := maskTrustBody(listA.Body.Bytes()), maskTrustBody(listB.Body.Bytes()); a != b {
		t.Fatalf("host lists differ:\nunknown %s\nknown   %s", a, b)
	}
	for _, s := range []string{known.Body.String(), listB.Body.String()} {
		if strings.Contains(s, homeName) || strings.Contains(s, home.String()) {
			t.Fatalf("the host must not see the home before it accepts: %s", s)
		}
	}
	// Nor in its audit log.
	assertHostAuditHidesHome := func(host shared.ID) {
		t.Helper()
		rows, err := f.db.QueryContext(ctx, `SELECT COALESCE(message, ''), COALESCE(metadata::text, ''), COALESCE(resource_name, '')
			FROM audit_logs WHERE tenant_id = $1`, host.String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		n := 0
		for rows.Next() {
			var msg, meta, name string
			if err := rows.Scan(&msg, &meta, &name); err != nil {
				t.Fatal(err)
			}
			n++
			for _, s := range []string{msg, meta, name} {
				if strings.Contains(s, homeName) || strings.Contains(s, home.String()) {
					t.Fatalf("host audit row names the home: %q %q %q", msg, meta, name)
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatal("the host's request is audited in its own log")
		}
	}
	assertHostAuditHidesHome(hostA)
	assertHostAuditHidesHome(hostB)

	// Only the known request reached the home, which sees the asking host.
	if f.members.noticesTo(home) != 1 {
		t.Fatalf("home notices: %d", f.members.noticesTo(home))
	}
	incoming, _ := f.svc.List(ctx, home)
	if len(incoming) != 1 || incoming[0].Direction != "incoming" {
		t.Fatalf("home list: %+v", incoming)
	}

	// Once the home accepts, the host sees its name.
	if _, err := f.svc.Accept(ctx, home, incoming[0].Trust.ID, homeOwner, false, audit.AuditContext{TenantID: home.String()}); err != nil {
		t.Fatal(err)
	}
	after := orgTrustCall(t, h.List, http.MethodGet, hostB, owner, nil)
	if !strings.Contains(after.Body.String(), homeName) {
		t.Fatalf("after acceptance the host sees the home's name: %s", after.Body)
	}
	if strings.Contains(orgTrustCall(t, h.List, http.MethodGet, hostA, owner, nil).Body.String(), homeName) {
		t.Fatal("the other host's request never reached the home and stays unnamed")
	}
}

// At most MaxRequestsPerDay requests per host in 24 hours, withdrawn ones
// included, the same for known and unknown domains, and enforced under the
// host's lock when requests race.
func TestOrgTrust_DailyLimit(t *testing.T) {
	ctx := context.Background()
	f := newTrustFixture(t, map[string]shared.ID{})
	h := handler.NewOrgTrustHandler(f.svc, logger.NewNop())
	host := f.org(t, "trust-cap")
	home := f.org(t, "trust-cap-home")
	knownDomain := uniqueDomain("known")
	f.owners.set(knownDomain, home)
	owner := createTestUser(t, f.db, "owner-"+shared.NewID().String()+"@host.example", "Owner")
	createTestMembership(t, f.db, host, owner, "owner")
	actx := audit.AuditContext{TenantID: host.String(), ActorID: owner.String()}

	// Racing requests: exactly the limit succeeds.
	var wg sync.WaitGroup
	var mu sync.Mutex
	var ok, limited int
	var first *orgtrustapp.View
	for i := 0; i < orgtrustapp.MaxRequestsPerDay+5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := f.svc.Request(ctx, host, owner, uniqueDomain("cap"), orgtrust.DefaultSettings(), actx)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
				if first == nil {
					first = v
				}
			case errors.Is(err, orgtrust.ErrDailyLimit):
				limited++
			default:
				t.Errorf("request: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != orgtrustapp.MaxRequestsPerDay || limited != 5 {
		t.Fatalf("racing requests: %d stored, %d limited", ok, limited)
	}
	// A known domain is limited the same way.
	if _, err := f.svc.Request(ctx, host, owner, knownDomain, orgtrust.DefaultSettings(), actx); !errors.Is(err, orgtrust.ErrDailyLimit) {
		t.Fatalf("known domain over the limit: %v", err)
	}
	// Withdrawing does not give a request back.
	if err := f.svc.Revoke(ctx, host, first.Trust.ID, actx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Request(ctx, host, owner, uniqueDomain("cap"), orgtrust.DefaultSettings(), actx); !errors.Is(err, orgtrust.ErrDailyLimit) {
		t.Fatalf("after a withdrawal: %v", err)
	}
	// The route answers 429.
	rec := orgTrustCall(t, h.Create, http.MethodPost, host, owner, map[string]any{"home_domain": uniqueDomain("cap")})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("route over the limit: %d %s", rec.Code, rec.Body)
	}
	if f.members.noticesTo(home) != 0 {
		t.Fatal("a refused request tells nobody")
	}
	// A day later the host may ask again.
	if _, err := f.db.ExecContext(ctx, `UPDATE tenant_trust_request_log SET created_at = created_at - interval '25 hours'
		WHERE host_tenant_id = $1`, host.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Request(ctx, host, owner, knownDomain, orgtrust.DefaultSettings(), actx); err != nil {
		t.Fatalf("after a day: %v", err)
	}
	// Another host is not limited by this one.
	other := f.org(t, "trust-cap-other")
	if _, err := f.svc.Request(ctx, other, owner, uniqueDomain("cap"), orgtrust.DefaultSettings(), audit.AuditContext{TenantID: other.String()}); err != nil {
		t.Fatalf("another host: %v", err)
	}
}

// Withdrawing and asking again does not tell the home again within the quiet
// period; after it, the home is told again. A home's decline keeps the host's
// request pending and tells the host nothing.
func TestOrgTrust_RepeatNoticeSuppressed(t *testing.T) {
	ctx := context.Background()
	f := newTrustFixture(t, map[string]shared.ID{})
	host := f.org(t, "trust-quiet")
	home := f.org(t, "trust-quiet-home")
	domain := uniqueDomain("quiet")
	f.owners.set(domain, home)
	owner := createTestUser(t, f.db, "owner-"+shared.NewID().String()+"@host.example", "Owner")
	createTestMembership(t, f.db, host, owner, "owner")
	actx := audit.AuditContext{TenantID: host.String(), ActorID: owner.String()}

	ask := func() *orgtrustapp.View {
		t.Helper()
		v, err := f.svc.Request(ctx, host, owner, domain, orgtrust.DefaultSettings(), actx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := ask()
	if f.members.noticesTo(home) != 1 {
		t.Fatalf("first request: %d notices", f.members.noticesTo(home))
	}
	for i := 0; i < 3; i++ {
		if err := f.svc.Revoke(ctx, host, v.Trust.ID, actx); err != nil {
			t.Fatal(err)
		}
		v = ask()
	}
	if n := f.members.noticesTo(home); n != 1 {
		t.Fatalf("withdraw and ask again within the quiet period: %d notices, want 1", n)
	}
	// The home still sees the latest request.
	if incoming, _ := f.svc.List(ctx, home); len(incoming) != 1 {
		t.Fatalf("home list: %+v", incoming)
	}
	// After the quiet period the home is told again.
	if _, err := f.db.ExecContext(ctx, `UPDATE tenant_trust_request_log SET created_at = created_at - interval '8 days'
		WHERE host_tenant_id = $1`, host.String()); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Revoke(ctx, host, v.Trust.ID, actx); err != nil {
		t.Fatal(err)
	}
	v = ask()
	if n := f.members.noticesTo(home); n != 2 {
		t.Fatalf("after the quiet period: %d notices, want 2", n)
	}

	// The home declines: the host still has its pending request, is not told,
	// and the home no longer sees it.
	if err := f.svc.Revoke(ctx, home, v.Trust.ID, audit.AuditContext{TenantID: home.String()}); err != nil {
		t.Fatalf("decline: %v", err)
	}
	if f.members.noticesTo(host) != 0 {
		t.Fatal("the host must not be told of a decline")
	}
	hostList, _ := f.svc.List(ctx, host)
	if len(hostList) != 1 || hostList[0].Trust.Status != orgtrust.StatusRequested || hostList[0].OtherName != "" || hostList[0].Domain != domain {
		t.Fatalf("host list after decline: %+v", hostList)
	}
	if incoming, _ := f.svc.List(ctx, home); len(incoming) != 0 {
		t.Fatalf("home list after decline: %+v", incoming)
	}
	if _, err := f.trusts.GetForTenant(ctx, home, v.Trust.ID); !errors.Is(err, orgtrust.ErrNotFound) {
		t.Fatalf("home reads a declined request: %v", err)
	}
	// Asking for the same domain again is refused as for any domain asked
	// for; the host withdraws first.
	if _, err := f.svc.Request(ctx, host, owner, domain, orgtrust.DefaultSettings(), actx); !errors.Is(err, orgtrust.ErrExists) {
		t.Fatalf("same domain after a decline: %v", err)
	}
}

// A home declining while the host edits the request's settings changes
// nothing the host sees: the edit read before the decline still applies (no
// 404, no 409), and the host's list is the same as before.
func TestOrgTrust_DeclineDuringSettingsEditIsInvisible(t *testing.T) {
	ctx := context.Background()
	f := newTrustFixture(t, map[string]shared.ID{})
	host := f.org(t, "trust-decline-edit")
	home := f.org(t, "trust-decline-edit-home")
	domain := uniqueDomain("edit")
	f.owners.set(domain, home)
	owner := createTestUser(t, f.db, "owner-"+shared.NewID().String()+"@host.example", "Owner")
	createTestMembership(t, f.db, host, owner, "owner")
	actx := audit.AuditContext{TenantID: host.String(), ActorID: owner.String()}

	v, err := f.svc.Request(ctx, host, owner, domain, orgtrust.DefaultSettings(), actx)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := f.svc.List(ctx, host)

	// The host reads the trust, the home declines, then the host writes.
	read, err := f.trusts.GetForTenant(ctx, host, v.Trust.ID)
	if err != nil {
		t.Fatal(err)
	}
	readAt := read.UpdatedAt
	if err := f.svc.Revoke(ctx, home, v.Trust.ID, audit.AuditContext{TenantID: home.String()}); err != nil {
		t.Fatalf("decline: %v", err)
	}
	read.Settings.MaxRole = orgtrust.MaxRoleViewer
	read.UpdatedAt = time.Now().UTC()
	if err := f.trusts.UpdateSettings(ctx, read, readAt); err != nil {
		t.Fatalf("an edit read before the decline must apply as if nothing happened, got %v", err)
	}
	// Through the service as well, after the decline.
	if _, err := f.svc.Update(ctx, host, v.Trust.ID, orgtrust.DefaultSettings(), actx); err != nil {
		t.Fatalf("host edit after a decline: %v", err)
	}
	after, _ := f.svc.List(ctx, host)
	if len(before) != 1 || len(after) != 1 {
		t.Fatalf("host list: before %d, after %d", len(before), len(after))
	}
	b, a := before[0], after[0]
	if b.Trust.ID != a.Trust.ID || b.Trust.Status != a.Trust.Status || b.OtherName != a.OtherName || b.Domain != a.Domain || a.OtherName != "" {
		t.Fatalf("host view changed after a decline: %+v vs %+v", b, a)
	}
	// A stale edit is still refused the same way whatever the home did.
	if err := f.trusts.UpdateSettings(ctx, read, readAt); !errors.Is(err, orgtrust.ErrStale) {
		t.Fatalf("an edit from an old version: %v, want ErrStale", err)
	}
	// The home cannot accept what it declined.
	if _, err := f.svc.Accept(ctx, home, v.Trust.ID, owner, false, audit.AuditContext{TenantID: home.String()}); !orgtrustapp.IsNotFound(err) {
		t.Fatalf("accept after decline: %v", err)
	}
}

func TestOrgTrust_DatabaseConstraints(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	a := createTestTenant(t, db, "trust-c1")
	t.Cleanup(func() { cleanupTestData(db, a) })
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO tenant_trusts (host_tenant_id, home_tenant_id) VALUES ($1, $1)`, a.String()); err == nil {
		t.Fatal("an organization must not trust itself")
	}
	b := createTestTenant(t, db, "trust-c2")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenant_trusts WHERE host_tenant_id = $1`, a.String())
		cleanupTestData(db, b)
	})
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO tenant_trusts (host_tenant_id, home_tenant_id, max_role) VALUES ($1, $2, 'admin')`, a.String(), b.String()); err == nil {
		t.Fatal("an external member is never an administrator: max_role admin must be refused")
	}
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO tenant_trusts (host_tenant_id, home_tenant_id, home_domain, status) VALUES ($1, NULL, 'x.example', 'active')`, a.String()); err == nil {
		t.Fatal("a request with no home is never active")
	}
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO tenant_trusts (host_tenant_id, home_tenant_id) VALUES ($1, NULL)`, a.String()); err == nil {
		t.Fatal("a request with no home names its domain")
	}
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO tenant_trusts (host_tenant_id, home_tenant_id, home_domain) VALUES ($1, NULL, 'y.example'), ($1, $2, 'y.example')`, a.String(), b.String()); err == nil {
		t.Fatal("a host asks for a domain once")
	}
}
