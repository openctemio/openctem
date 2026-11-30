package orgtrust

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// msgTrusts is an in-memory repository with the same visibility rules as the
// database one: a trust is seen by its host and, when it has one, its home.
type msgTrusts struct {
	mu sync.Mutex
	m  map[shared.ID]*orgtrust.Trust
}

func (r *msgTrusts) CreateRequest(_ context.Context, t *orgtrust.Trust, _ orgtrust.RequestLimits) (orgtrust.RequestOutcome, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.m {
		if o.HostTenantID == t.HostTenantID && o.HomeDomain == t.HomeDomain {
			return orgtrust.RequestOutcome{}, orgtrust.ErrExists
		}
	}
	for _, o := range r.m {
		if t.HasHome() && o.HostTenantID == t.HostTenantID && o.HomeTenantID == t.HomeTenantID {
			t.HomeTenantID = shared.ID{}
		}
	}
	r.m[t.ID] = t
	return orgtrust.RequestOutcome{NotifyHome: t.HasHome()}, nil
}
func (r *msgTrusts) store(t *orgtrust.Trust) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := *t
	r.m[t.ID] = &c
}
func (r *msgTrusts) Accept(_ context.Context, t *orgtrust.Trust) error {
	r.store(t)
	return nil
}
func (r *msgTrusts) UpdateSettings(_ context.Context, t *orgtrust.Trust, _ time.Time) error {
	r.store(t)
	return nil
}
func (r *msgTrusts) Decline(_ context.Context, home, id shared.ID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.m[id]
	if !ok || !t.HasHome() || t.HomeTenantID != home || t.IsActive() {
		return orgtrust.ErrNotFound
	}
	t.HomeTenantID = shared.ID{}
	return nil
}
func (r *msgTrusts) GetForTenant(_ context.Context, tenantID, id shared.ID) (*orgtrust.Trust, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.m[id]
	if !ok || (t.HostTenantID != tenantID && (!t.HasHome() || t.HomeTenantID != tenantID)) {
		return nil, orgtrust.ErrNotFound
	}
	c := *t
	return &c, nil
}
func (r *msgTrusts) GetPair(context.Context, shared.ID, shared.ID) (*orgtrust.Trust, error) {
	return nil, orgtrust.ErrNotFound
}
func (r *msgTrusts) ListForTenant(_ context.Context, tenantID shared.ID) ([]*orgtrust.Trust, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*orgtrust.Trust
	for _, t := range r.m {
		if t.HostTenantID == tenantID || (t.HasHome() && t.HomeTenantID == tenantID) {
			c := *t
			out = append(out, &c)
		}
	}
	return out, nil
}
func (r *msgTrusts) Delete(_ context.Context, _, id shared.ID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, id)
	return nil
}

type domainOwners map[string]shared.ID

func (o domainOwners) OwnerOfDomain(_ context.Context, d string) (shared.ID, bool, error) {
	id, ok := o[d]
	return id, ok, nil
}

type noteMembers struct {
	names map[shared.ID]string
	to    []shared.ID
	msgs  []*notificationdom.Message
}

func (n *noteMembers) SuspendExternalMembersFromHome(context.Context, shared.ID, shared.ID, string) (int, error) {
	return 0, nil
}
func (n *noteMembers) NotifyAdminsMsg(_ context.Context, id shared.ID, msg *notificationdom.Message, _, _, _ string) {
	n.to = append(n.to, id)
	n.msgs = append(n.msgs, msg)
}
func (n *noteMembers) TenantName(_ context.Context, id shared.ID) string { return n.names[id] }

func newTestService(home shared.ID, members *noteMembers) *Service {
	svc := NewService(&msgTrusts{m: map[shared.ID]*orgtrust.Trust{}}, domainOwners{"home.example": home, "home2.example": home}, members, nil, logger.NewNop())
	svc.SetSideEffectRunner(func(f func()) { f() })
	return svc
}

func TestTrustNotices_MessageCodes(t *testing.T) {
	ctx := context.Background()
	host, home, actor := shared.NewID(), shared.NewID(), shared.NewID()
	members := &noteMembers{names: map[shared.ID]string{host: "Host Co", home: "Home Co"}}
	svc := newTestService(home, members)

	v, err := svc.Request(ctx, host, actor, "home.example", orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if m := members.msgs[0]; members.to[0] != home || m == nil || m.Code != "trust.requested" || m.Params["org"] != "Host Co" {
		t.Fatalf("requested: to %v msg %+v", members.to, m)
	}
	if _, err := svc.Accept(ctx, home, v.Trust.ID, actor, false, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if m := members.msgs[1]; members.to[1] != host || m == nil || m.Code != "trust.accepted" || m.Params["org"] != "Home Co" {
		t.Fatalf("accepted: to %v msg %+v", members.to, m)
	}
	if err := svc.Revoke(ctx, host, v.Trust.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if m := members.msgs[2]; members.to[2] != home || m == nil || m.Code != "trust.ended" || m.Params["org"] != "Host Co" {
		t.Fatalf("ended: to %v msg %+v", members.to, m)
	}
}

// The host's view of a request is the same whether or not an organization
// holds the domain, and never names the home before it accepts.
func TestRequest_SameViewForEveryDomain(t *testing.T) {
	ctx := context.Background()
	host, home, actor := shared.NewID(), shared.NewID(), shared.NewID()
	members := &noteMembers{names: map[shared.ID]string{host: "Host Co", home: "Home Co"}}
	svc := newTestService(home, members)

	known, err := svc.Request(ctx, host, actor, "Home.Example.", orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := svc.Request(ctx, host, actor, "nobody.example", orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil {
		t.Fatalf("unknown domain must be accepted like any other: %v", err)
	}
	shape := func(v View) View {
		return View{Direction: v.Direction, OtherName: v.OtherName}
	}
	if !reflect.DeepEqual(shape(*known), shape(*unknown)) || known.OtherName != "" {
		t.Fatalf("views differ or name the home: %+v vs %+v", *known, *unknown)
	}
	if known.Domain != "home.example" || unknown.Domain != "nobody.example" {
		t.Fatalf("the view shows the domain asked for: %q %q", known.Domain, unknown.Domain)
	}
	views, _ := svc.List(ctx, host)
	for _, v := range views {
		if v.OtherName != "" || v.Direction != "outgoing" || v.Trust.Status != orgtrust.StatusRequested {
			t.Fatalf("host list before acceptance: %+v", v)
		}
	}
	// Only the known domain reached an organization.
	if len(members.to) != 1 || members.to[0] != home {
		t.Fatalf("notices: %v", members.to)
	}
	// A second domain of the same home looks like any other request too, and
	// does not tell the home again.
	second, err := svc.Request(ctx, host, actor, "home2.example", orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil || second.OtherName != "" || second.Trust.HasHome() {
		t.Fatalf("second domain of the same home: %+v %v", second, err)
	}
	if len(members.to) != 1 {
		t.Fatalf("second domain must not notify: %v", members.to)
	}
	// Asking for the same domain twice is refused the same way for both.
	if _, err := svc.Request(ctx, host, actor, "home.example", orgtrust.DefaultSettings(), auditapp.AuditContext{}); !errors.Is(err, orgtrust.ErrExists) {
		t.Fatalf("known again: %v", err)
	}
	if _, err := svc.Request(ctx, host, actor, "nobody.example", orgtrust.DefaultSettings(), auditapp.AuditContext{}); !errors.Is(err, orgtrust.ErrExists) {
		t.Fatalf("unknown again: %v", err)
	}
	// A malformed domain is refused before any lookup, the same for all.
	if _, err := svc.Request(ctx, host, actor, "not a domain", orgtrust.DefaultSettings(), auditapp.AuditContext{}); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("malformed: %v", err)
	}
	// The home sees the request with the host's name.
	hv, _ := svc.List(ctx, home)
	if len(hv) != 1 || hv[0].Direction != "incoming" || hv[0].OtherName != "Host Co" || hv[0].Domain != "" {
		t.Fatalf("home list: %+v", hv)
	}
	// Settings changes answer the host with the same view.
	upd, err := svc.Update(ctx, host, known.Trust.ID, orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil || upd.OtherName != "" {
		t.Fatalf("update view: %+v %v", upd, err)
	}
	// After acceptance the host sees the name.
	if _, err := svc.Accept(ctx, home, known.Trust.ID, actor, false, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	views, _ = svc.List(ctx, host)
	named := 0
	for _, v := range views {
		if v.OtherName == "Home Co" {
			named++
		}
	}
	if named != 1 {
		t.Fatalf("after acceptance exactly the accepted trust names the home: %+v", views)
	}
}

// A home declining a request leaves the host with a pending request, tells the
// host nothing, and the home no longer sees it.
func TestRevoke_DeclineLooksLikeNobody(t *testing.T) {
	ctx := context.Background()
	host, home, actor := shared.NewID(), shared.NewID(), shared.NewID()
	members := &noteMembers{names: map[shared.ID]string{host: "Host Co", home: "Home Co"}}
	svc := newTestService(home, members)

	v, err := svc.Request(ctx, host, actor, "home.example", orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, home, v.Trust.ID, auditapp.AuditContext{}); err != nil {
		t.Fatalf("decline: %v", err)
	}
	for _, to := range members.to {
		if to == host {
			t.Fatal("the host must not be told of a decline")
		}
	}
	views, _ := svc.List(ctx, host)
	if len(views) != 1 || views[0].Trust.Status != orgtrust.StatusRequested || views[0].OtherName != "" {
		t.Fatalf("host list after decline: %+v", views)
	}
	if hv, _ := svc.List(ctx, home); len(hv) != 0 {
		t.Fatalf("home must not see a declined request: %+v", hv)
	}
	// Nobody can accept it any more.
	if _, err := svc.Accept(ctx, home, v.Trust.ID, actor, false, auditapp.AuditContext{}); !IsNotFound(err) {
		t.Fatalf("accept after decline: %v", err)
	}
	if _, err := svc.Accept(ctx, host, v.Trust.ID, actor, false, auditapp.AuditContext{}); !errors.Is(err, ErrNotYourSide) {
		t.Fatalf("host accepting its own request: %v", err)
	}
}

// Withdrawing a pending request tells the home nothing.
func TestRevoke_WithdrawPendingIsQuiet(t *testing.T) {
	ctx := context.Background()
	host, home, actor := shared.NewID(), shared.NewID(), shared.NewID()
	members := &noteMembers{names: map[shared.ID]string{host: "Host Co", home: "Home Co"}}
	svc := newTestService(home, members)
	v, err := svc.Request(ctx, host, actor, "home.example", orgtrust.DefaultSettings(), auditapp.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, host, v.Trust.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if len(members.to) != 1 {
		t.Fatalf("only the request itself is told: %v", members.to)
	}
}
