package signinlock

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// world is everything the service talks to; steps is what happened, in order.
type world struct {
	steps []string

	sessions            []ssolock.Session
	offErr, usageErr    error
	stopErr             error
	locked              bool
	lockErr             error
	seen                time.Time
	alreadyLocked       bool
	previewLock         bool
	asked               ssolock.TurnOff
	usageAsked          identityprovider.UsageQuery
	revoked             []string
	told                []auth.ConnectionChange
	platform            []*admin.AuditLog
	organization        []auditapp.AuditEvent
	organizationContext []auditapp.AuditContext
}

func (w *world) step(s string) { w.steps = append(w.steps, s) }

func (w *world) Connection(context.Context, shared.ID, string) (ssolock.Connection, error) {
	return ssolock.Connection{Provider: "entra_id", Name: "Corp", On: true}, nil
}
func (w *world) SignedInThrough(_ context.Context, _ shared.ID, _ string, lock bool) (int, error) {
	w.previewLock = lock
	return 7, nil
}
func (w *world) Lock(_ context.Context, in ssolock.LockRequest) ([]ssolock.Session, error) {
	w.step("lock")
	w.asked = ssolock.TurnOff{TenantID: in.TenantID, Reason: in.Reason, By: in.By, At: in.At}
	return w.sessions, w.lockErr
}
func (w *world) TurnedOnSince(context.Context, shared.ID) ([]ssolock.Connection, error) {
	return []ssolock.Connection{{Provider: "entra_id", Name: "Corp", On: true}}, nil
}
func (w *world) TurnOff(_ context.Context, in ssolock.TurnOff) (ssolock.TurnedOff, error) {
	w.step("off")
	w.asked = in
	if w.offErr != nil {
		return ssolock.TurnedOff{}, w.offErr
	}
	return ssolock.TurnedOff{Connection: ssolock.Connection{Provider: "entra_id", Name: "Corp"}, Locked: in.Lock, Sessions: w.sessions, ChangesClosed: 2}, nil
}
func (w *world) Unlock(_ context.Context, _ shared.ID, seen time.Time) (bool, error) {
	w.step("unlock")
	w.seen = seen
	return w.locked, nil
}
func (w *world) Get(context.Context, shared.ID) (*ssolock.Lock, error) {
	if w.alreadyLocked {
		return &ssolock.Lock{Reason: "r"}, nil
	}
	return nil, nil //nolint:nilnil // not locked
}
func (w *world) ConnectionUsage(_ context.Context, q identityprovider.UsageQuery) (identityprovider.ConnectionUsage, error) {
	w.usageAsked = q
	return identityprovider.ConnectionUsage{Members: 42, MayLoseAccess: 5, Owners: 2, OwnersStillIn: 1, Required: true}, w.usageErr
}
func (w *world) SessionsRevoked(_ context.Context, ids []string) {
	w.step("cut")
	w.revoked = ids
}
func (w *world) RevokeOrganization(context.Context, string) { w.step("sockets") }
func (w *world) ConnectionChanged(_ context.Context, c auth.ConnectionChange) {
	w.step("tell")
	w.told = append(w.told, c)
}
func (w *world) Create(_ context.Context, l *admin.AuditLog) error {
	w.platform = append(w.platform, l)
	return nil
}
func (w *world) LogEvent(_ context.Context, c auditapp.AuditContext, e auditapp.AuditEvent) error {
	w.organization, w.organizationContext = append(w.organization, e), append(w.organizationContext, c)
	return nil
}

func (w *world) service() *Service {
	return NewService(Deps{Store: w, Usage: w, Sessions: w, Sockets: w, Owners: w, PlatformLog: w, OrganizationLog: w,
		SocialSignIns: func() (google, microsoft, github bool) { return true, false, true },
		StopRequiring: func(_ context.Context, _ shared.ID, c auditapp.AuditContext) error {
			w.step("stop requiring")
			w.organizationContext = append(w.organizationContext, c)
			return w.stopErr
		},
	}, logger.NewNop())
}

func request(change func(*Request)) Request {
	r := Request{TenantID: shared.NewID(), ConnectionID: shared.NewID().String(), Lock: true, Reason: "  the directory was taken over "}
	if change != nil {
		change(&r)
	}
	return r
}

func operator(t *testing.T) *admin.AdminUser {
	t.Helper()
	a, err := admin.NewAdminUser("ops@example.com", "Ops", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// named is what a request of the console carries about the administrator.
func named(org shared.ID) auditapp.AuditContext {
	return auditapp.AuditContext{TenantID: org.String(), ActorEmail: "platform-admin:ops@example.com", ActorIP: "198.51.100.7", UserAgent: "browser"}
}

// wantUnnamed checks that the organization's log was given nothing about the
// administrator, and that the platform's own log was.
func (w *world) wantUnnamed(t *testing.T, org shared.ID, entries int) {
	t.Helper()
	want := auditapp.AuditContext{TenantID: org.String(), ActorEmail: auditapp.PlatformActor}
	if len(w.organizationContext) != entries {
		t.Errorf("%d entries, want %d", len(w.organizationContext), entries)
	}
	for _, c := range w.organizationContext {
		if c != want {
			t.Errorf("the organization's log was given %+v, want %+v", c, want)
		}
	}
	for _, l := range w.platform {
		if l.AdminEmail != "ops@example.com" || l.IPAddress != "198.51.100.7" || l.UserAgent != "browser" {
			t.Errorf("the platform's log has %q %q %q", l.AdminEmail, l.IPAddress, l.UserAgent)
		}
	}
}

func TestTurnOff_CutsAccessFirstThenTells(t *testing.T) {
	person := shared.NewID()
	w := &world{sessions: []ssolock.Session{{ID: "a", UserID: person.String()}, {ID: "b", UserID: person.String()}, {ID: "c", UserID: shared.NewID().String()}}}
	in := request(func(r *Request) { r.StopRequiring = true })
	actx := named(in.TenantID)
	got, err := w.service().TurnOff(context.Background(), operator(t), in, actx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"off", "cut", "sockets", "stop requiring", "tell"}; !slices.Equal(w.steps, want) {
		t.Errorf("order %v, want %v", w.steps, want)
	}
	if strings.Join(w.revoked, "") != "abc" {
		t.Errorf("access tokens cut for %v", w.revoked)
	}
	if got.Numbers == nil || got.Numbers.SignedOut != 2 || got.Numbers.MayLoseAccess != 5 || got.Numbers.Owners != 2 || got.Numbers.OwnersStillIn != 1 {
		t.Errorf("numbers %+v, want the 2 people really signed out", got.Numbers)
	}
	if !got.Locked || !got.StoppedRequiring || got.StopRequiringFailed {
		t.Errorf("answer %+v", got)
	}
	if w.asked.Reason != "the directory was taken over" || w.asked.By.IsZero() || w.asked.At.IsZero() {
		t.Errorf("stored %+v", w.asked)
	}
	if len(w.told) != 1 || w.told[0].Action != auth.ConnectionStopped || !w.told[0].ByPlatform || !w.told[0].Locked || w.told[0].Reason != w.asked.Reason {
		t.Errorf("owners told %+v", w.told)
	}
	if len(w.platform) != 1 || w.platform[0].Action != ActionTurnedOff || w.platform[0].Severity != "critical" || w.platform[0].RequestBody["reason"] != w.asked.Reason {
		t.Errorf("platform log %+v", w.platform)
	}
	if len(w.organization) != 1 || w.organization[0].Action != auditdom.ActionSSOConnectionTurnedOff || w.organization[0].Severity != auditdom.SeverityCritical ||
		w.organization[0].Metadata["reason"] != w.asked.Reason || w.organization[0].Metadata["changes_closed"] != 2 {
		t.Errorf("organization log %+v", w.organization)
	}
	w.wantUnnamed(t, in.TenantID, 2)
}

func TestTurnOff_NeedsAReasonAndAnAdministrator(t *testing.T) {
	for name, reason := range map[string]string{"none": " ", "too long": strings.Repeat("x", 501), "more than one line": "a\nb"} {
		w := &world{}
		_, err := w.service().TurnOff(context.Background(), operator(t), request(func(r *Request) { r.Reason = reason }), auditapp.AuditContext{})
		if !errors.Is(err, consolesetting.ErrReasonRequired) || len(w.steps) != 0 {
			t.Errorf("%s: %v, did %v", name, err, w.steps)
		}
	}
	w := &world{}
	if _, err := w.service().TurnOff(context.Background(), nil, request(nil), auditapp.AuditContext{}); err == nil || len(w.steps) != 0 {
		t.Errorf("without an administrator: %v, did %v", err, w.steps)
	}
}

// Nothing that comes after the connection is off can make it look as if it
// were still on.
func TestTurnOff_LaterFailuresAreReported(t *testing.T) {
	w := &world{usageErr: errors.New("slow"), stopErr: errors.New("conflict")}
	got, err := w.service().TurnOff(context.Background(), operator(t), request(func(r *Request) { r.StopRequiring = true }), auditapp.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Numbers != nil || got.StoppedRequiring || !got.StopRequiringFailed || len(w.told) != 1 || len(w.platform) != 1 || len(w.organization) != 1 {
		t.Errorf("answer %+v, told %d, logs %d and %d", got, len(w.told), len(w.platform), len(w.organization))
	}

	w = &world{offErr: identityprovider.ErrNotFound}
	if _, err := w.service().TurnOff(context.Background(), operator(t), request(nil), auditapp.AuditContext{}); !errors.Is(err, identityprovider.ErrNotFound) {
		t.Errorf("got %v", err)
	}
	if !slices.Equal(w.steps, []string{"off"}) || len(w.platform)+len(w.organization) != 0 {
		t.Errorf("a refused request did %v", w.steps)
	}
}

func TestTurnOff_PreviewFollowsTheChoice(t *testing.T) {
	for _, stop := range []bool{false, true} {
		w := &world{}
		in := request(nil)
		in.StopRequiring, in.Lock = stop, stop
		got, err := w.service().Preview(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Numbers.SignedOut != 7 || got.Numbers.MayLoseAccess != 5 || got.Connection.Name != "Corp" || !got.Required {
			t.Errorf("%+v", got)
		}
		if w.previewLock != stop {
			t.Errorf("counted with the lock %v, want %v", w.previewLock, stop)
		}
		q := w.usageAsked
		if q.AsIfNotRequired != stop || !q.SocialGoogle || q.SocialMicrosoft || !q.SocialGitHub || q.TenantID != in.TenantID || q.ConnectionID != in.ConnectionID {
			t.Errorf("counted with %+v", q)
		}
		if len(w.steps) != 0 {
			t.Errorf("looking changed something: %v", w.steps)
		}
	}
	w := &world{usageErr: errors.New("slow")}
	if _, err := w.service().Preview(context.Background(), Request{TenantID: shared.NewID(), ConnectionID: "x"}); err == nil {
		t.Error("numbers that could not be counted were shown")
	}
}

func TestUnlock_ToldAndLoggedOnce(t *testing.T) {
	w := &world{locked: true}
	org, seen := shared.NewID(), time.Now()
	if err := w.service().Unlock(context.Background(), operator(t), org, seen, " the directory is safe ", named(org)); err != nil {
		t.Fatal(err)
	}
	if !w.seen.Equal(seen) {
		t.Errorf("unlocked the lock of %v, want the one it saw", w.seen)
	}
	if len(w.told) != 1 || w.told[0].Action != auth.ConnectionUnlocked || w.told[0].Reason != "the directory is safe" || w.told[0].TenantID != org {
		t.Errorf("owners told %+v", w.told)
	}
	if len(w.platform) != 1 || w.platform[0].Action != ActionUnlocked || len(w.organization) != 1 || w.organization[0].Action != auditdom.ActionSSOUnlocked {
		t.Errorf("logs %+v %+v", w.platform, w.organization)
	}
	w.wantUnnamed(t, org, 1)

	w = &world{}
	if err := w.service().Unlock(context.Background(), operator(t), org, seen, "again", auditapp.AuditContext{}); !errors.Is(err, ErrNotLocked) || len(w.told)+len(w.platform) != 0 {
		t.Errorf("not locked: %v, told %d", err, len(w.told))
	}
	if err := w.service().Unlock(context.Background(), operator(t), org, seen, "", auditapp.AuditContext{}); !errors.Is(err, consolesetting.ErrReasonRequired) {
		t.Errorf("without a reason: %v", err)
	}
}

// Locking without a connection to turn off cuts access, logs and tells like turning
// one off.
func TestLockNow_CutsAccessThenTells(t *testing.T) {
	person := shared.NewID().String()
	w := &world{sessions: []ssolock.Session{{ID: "a", UserID: person}, {ID: "b", UserID: person}}}
	org := shared.NewID()
	people, err := w.service().LockNow(context.Background(), operator(t), org, " the directory was taken over ", named(org))
	if err != nil || people != 1 {
		t.Fatalf("%d people, %v; want 1", people, err)
	}
	if want := []string{"lock", "cut", "sockets", "tell"}; !slices.Equal(w.steps, want) {
		t.Errorf("order %v, want %v", w.steps, want)
	}
	if strings.Join(w.revoked, "") != "ab" || w.asked.Reason != "the directory was taken over" || w.asked.By.IsZero() || w.asked.At.IsZero() {
		t.Errorf("cut %v, stored %+v", w.revoked, w.asked)
	}
	if len(w.told) != 1 || w.told[0].Action != auth.ConnectionsLocked || w.told[0].Reason != w.asked.Reason || !w.told[0].ByPlatform || w.told[0].TenantID != org {
		t.Errorf("owners told %+v", w.told)
	}
	if len(w.platform) != 1 || w.platform[0].Action != ActionLocked || w.platform[0].Severity != "critical" ||
		len(w.organization) != 1 || w.organization[0].Action != auditdom.ActionSSOLocked || w.organization[0].Severity != auditdom.SeverityCritical {
		t.Errorf("logs %+v %+v", w.platform, w.organization)
	}
	w.wantUnnamed(t, org, 1)
}

func TestLockNow_RefusedDoesNothing(t *testing.T) {
	ctx, org := context.Background(), shared.NewID()
	w := &world{lockErr: ssolock.ErrConnectionOn}
	if _, err := w.service().LockNow(ctx, operator(t), org, "reason", auditapp.AuditContext{}); !errors.Is(err, ssolock.ErrConnectionOn) || !slices.Equal(w.steps, []string{"lock"}) {
		t.Errorf("a connection is on: %v, did %v", err, w.steps)
	}
	w = &world{}
	if _, err := w.service().LockNow(ctx, operator(t), org, " ", auditapp.AuditContext{}); !errors.Is(err, consolesetting.ErrReasonRequired) || len(w.steps) != 0 {
		t.Errorf("without a reason: %v, did %v", err, w.steps)
	}
	if _, err := w.service().LockNow(ctx, nil, org, "reason", auditapp.AuditContext{}); err == nil || len(w.steps) != 0 {
		t.Errorf("without an administrator: %v, did %v", err, w.steps)
	}
}

func TestLock_SaysWhatWasTurnedOnSince(t *testing.T) {
	w := &world{alreadyLocked: true}
	got, err := w.service().Lock(context.Background(), shared.NewID())
	if err != nil || got == nil || len(got.TurnedOnSince) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	w = &world{}
	if got, err := w.service().Lock(context.Background(), shared.NewID()); err != nil || got != nil {
		t.Errorf("not locked: %+v %v", got, err)
	}
}
