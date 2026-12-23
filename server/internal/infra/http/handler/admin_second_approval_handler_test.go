package handler

// The optional second approval of private networks and platform roles with
// the real gate (adminapproval.Service) over in-memory stores: what happens
// when one platform owner is all there is, and when the setting cannot be
// read (docs/specs/optional-second-approval.md, R5, R6, R8).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/app/privatedestinations"
	"github.com/openctemio/openctem/server/internal/app/secondapprovalpolicy"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// owners lists the active administrators.
type owners struct {
	admin.Repository
	list []*admin.AdminUser
}

func (o owners) ListActive(context.Context) ([]*admin.AdminUser, error) { return o.list, nil }

// noApprovals holds no approval: every use is "approval required".
type noApprovals struct{ admin.ApprovalRepository }

func (noApprovals) Consume(context.Context, shared.ID, admin.ApprovalAction, string, time.Time) (*admin.Approval, error) {
	return nil, admin.ErrApprovalNotFound
}

func (noApprovals) FindPending(context.Context, shared.ID, admin.ApprovalAction, string, time.Time) (*admin.Approval, error) {
	return nil, admin.ErrApprovalNotFound
}

type brokenSettings struct{ platformsetting.Repository }

func (brokenSettings) Get(context.Context, string) (platformsetting.State, error) {
	return platformsetting.State{}, errors.New("database down")
}

type secondFixture struct {
	h       *AdminPlatformSettingsHandler
	actor   *admin.AdminUser
	repo    *cst.Repo
	audit   *cst.Audit
	notices *cst.Notifier
}

// newSecond builds the handler with n platform owners on the roster (the
// first is the actor). When broken, the approval setting cannot be read.
func newSecond(t *testing.T, n int, broken bool) *secondFixture {
	t.Helper()
	f := &secondFixture{repo: cst.NewRepo(), audit: &cst.Audit{}, notices: &cst.Notifier{}}
	f.actor = cst.SuperAdmin(t)
	roster := []*admin.AdminUser{f.actor}
	for i := 1; i < n; i++ {
		a, err := admin.NewAdminUser("owner"+string(rune('a'+i))+"@op.example", "Owner", admin.AdminRoleSuperAdmin, nil)
		if err != nil {
			t.Fatal(err)
		}
		roster = append(roster, a)
	}
	log := logger.NewNop()
	gate := adminapproval.NewService(noApprovals{}, owners{list: roster}, f.audit, log)
	recorder := cst.Recorder(f.audit, f.notices)
	var settingsRepo platformsetting.Repository = f.repo
	if broken {
		settingsRepo = brokenSettings{}
	}
	nets := privatedestinations.NewService(f.repo, recorder, log)
	nets.SetApplier(func([]string) error { return nil })
	f.h = NewAdminPlatformSettingsHandler(nil, log).WithApprovals(gate)
	f.h.PrivateDestinations = nets
	f.h.SecondApproval = secondapprovalpolicy.NewService(settingsRepo, recorder, log)
	return f
}

func (f *secondFixture) call(t *testing.T, fn http.HandlerFunc, body any) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(body)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/x", &buf)
	r = r.WithContext(context.WithValue(r.Context(), middleware.AdminUserKey, f.actor))
	w := httptest.NewRecorder()
	fn(w, r)
	return w.Code, w.Body.String()
}

func (f *secondFixture) openRange(t *testing.T) (int, string) {
	t.Helper()
	return f.call(t, f.h.UpdatePrivateDestinations, map[string]any{
		"ranges": []map[string]string{{"cidr": "10.9.0.0/16"}}, "reason": "office tracker network", "version": 0})
}

func (f *secondFixture) actions() string {
	var out []string
	for _, e := range f.audit.Entries {
		out = append(out, e.Action)
	}
	return strings.Join(out, " ")
}

// R5 (scenario 10): turning it on with no other owner who can approve is
// refused, and nothing is stored; with another owner it works.
func TestSecondApprovalSetting_TurnOnAloneIsRefused(t *testing.T) {
	f := newSecond(t, 1, false)
	code, body := f.call(t, f.h.UpdateSecondApproval, map[string]any{"enabled": true, "reason": "two owners now", "version": 0})
	if code != http.StatusConflict || !strings.Contains(body, string(CodeSecondApproverRequired)) || !strings.Contains(body, "another platform owner") {
		t.Fatalf("turn on alone: %d %s", code, body)
	}
	if f.repo.Raw(secondapprovalpolicy.SettingKey) != "" {
		t.Fatal("a refused change stored something")
	}
	two := newSecond(t, 2, false)
	if code, body = two.call(t, two.h.UpdateSecondApproval, map[string]any{"enabled": true, "reason": "two owners now", "version": 0}); code != http.StatusOK {
		t.Fatalf("turn on with two owners: %d %s", code, body)
	}
}

// R6 (scenario 11): turning it off with two owners asks, and nothing changes;
// with one owner left it runs alone, audited and announced. Saving off while
// it is off and readable asks nothing.
func TestSecondApprovalSetting_TurnOff(t *testing.T) {
	two := newSecond(t, 2, false)
	if _, err := two.h.SecondApproval.Update(context.Background(), two.actor, true, "on", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	code, body := two.call(t, two.h.UpdateSecondApproval, map[string]any{"enabled": false, "reason": "back to one", "version": 1})
	if code != http.StatusPreconditionRequired || !strings.Contains(body, string(admin.ApprovalSecondApprovalOff)) {
		t.Fatalf("turn off with two owners: %d %s", code, body)
	}
	if !two.h.SecondApproval.Required(context.Background()) {
		t.Fatal("it turned off without the approval")
	}

	one := newSecond(t, 1, false)
	if _, err := one.h.SecondApproval.Update(context.Background(), one.actor, true, "on", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if code, body = one.call(t, one.h.UpdateSecondApproval, map[string]any{"enabled": false, "reason": "back to one", "version": 1}); code != http.StatusOK {
		t.Fatalf("turn off with one owner: %d %s", code, body)
	}
	if one.h.SecondApproval.Required(context.Background()) || !strings.Contains(one.actions(), adminapproval.ActionSingleAdmin) {
		t.Fatalf("the single-owner change was not made and audited: %s", one.actions())
	}
	if one.notices.Count() < 2 {
		t.Fatalf("the change was not announced: %d notices", one.notices.Count())
	}

	// Off and readable: saving off again changes nothing and asks nothing.
	before := len(two.audit.Entries)
	off := newSecond(t, 2, false)
	if code, body = off.call(t, off.h.UpdateSecondApproval, map[string]any{"enabled": false, "reason": "still off", "version": 0}); code != http.StatusOK {
		t.Fatalf("off over off: %d %s", code, body)
	}
	if strings.Contains(off.actions(), "approval.") || before != len(two.audit.Entries) {
		t.Fatalf("off over off asked: %s", off.actions())
	}
}

// R8 (scenario 12): a setting that cannot be read asks for the approval; with
// one owner the single-owner rule applies, audited and announced, so nobody
// is locked out.
func TestUnreadableSetting_AsksUnlessOneOwner(t *testing.T) {
	two := newSecond(t, 2, true)
	code, body := two.openRange(t)
	if code != http.StatusPreconditionRequired || !strings.Contains(body, string(admin.ApprovalPrivateNetworksOpen)) {
		t.Fatalf("unreadable setting, two owners: %d %s", code, body)
	}
	if strings.Contains(two.repo.Raw(privatedestinations.SettingKey), "10.9.0.0") {
		t.Fatal("the range was stored")
	}
	one := newSecond(t, 1, true)
	if code, body = one.openRange(t); code != http.StatusOK {
		t.Fatalf("unreadable setting, one owner: %d %s", code, body)
	}
	if !strings.Contains(one.actions(), adminapproval.ActionSingleAdmin) || !strings.Contains(one.notices.All(), "Added: 10.9.0.0/16") {
		t.Fatalf("not audited and announced: %s", one.actions())
	}
}

// R1 (scenario 1): nothing stored means the gate does not run at all, with
// two owners, and the range is announced.
func TestDefaultOff_NoGate(t *testing.T) {
	f := newSecond(t, 2, false)
	if code, body := f.openRange(t); code != http.StatusOK {
		t.Fatalf("open with the setting off: %d %s", code, body)
	}
	if strings.Contains(f.actions(), "approval.") {
		t.Fatalf("the gate ran: %s", f.actions())
	}
	if !strings.Contains(f.notices.All(), "Added: 10.9.0.0/16") {
		t.Fatalf("not announced: %s", f.notices.All())
	}
}
