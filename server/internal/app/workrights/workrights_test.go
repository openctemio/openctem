package workrights

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type boundKey struct{}

// fake answers all three reads; each error is given once, in order.
type fake struct {
	inactive, gone     bool
	role               tenantdom.Role
	perms              []string
	active, role2, prm []error
	reads              int
}

func next(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

func (f *fake) AssertMayAct(context.Context, shared.ID, shared.ID) error {
	f.reads++
	if err := next(&f.active); err != nil {
		return err
	}
	if f.inactive {
		return datascope.ErrInactivePrincipal
	}
	return nil
}

func (f *fake) GetMembership(_ context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error) {
	f.reads++
	if err := next(&f.role2); err != nil {
		return nil, err
	}
	if f.gone {
		return nil, shared.ErrNotFound
	}
	return tenantdom.NewMembership(userID, tenantID, f.role, nil)
}

func (f *fake) GetUserPermissions(context.Context, string, string) ([]string, error) {
	f.reads++
	return f.perms, next(&f.prm)
}

func checker(f *fake) *Checker {
	c := New(f, f, f, func(ctx context.Context, r Rights) (context.Context, error) {
		return context.WithValue(ctx, boundKey{}, r), nil
	})
	c.SetRetryWaits(time.Millisecond, time.Millisecond)
	return c
}

func work(perms ...permission.Permission) Work {
	return Work{TenantID: shared.NewID(), PersonID: shared.NewID(), Permissions: perms}
}

func TestCheck_ReturnsTheRightsOfNow(t *testing.T) {
	for name, tc := range map[string]struct {
		f     *fake
		admin bool
		reads int
	}{
		"member":        {&fake{role: tenantdom.RoleViewer, perms: []string{"findings:status"}}, false, 3},
		"administrator": {&fake{role: tenantdom.RoleAdmin}, true, 2},
		"owner":         {&fake{role: tenantdom.RoleOwner}, true, 2},
	} {
		t.Run(name, func(t *testing.T) {
			w := work(permission.FindingsStatus)
			ctx, r, err := checker(tc.f).Check(context.Background(), w)
			if err != nil {
				t.Fatal(err)
			}
			bound, ok := ctx.Value(boundKey{}).(Rights)
			if !ok || bound.PersonID != w.PersonID || bound.TenantID != w.TenantID || bound.Admin != tc.admin || r.Admin != tc.admin {
				t.Errorf("rights = %+v, context carries %+v", r, bound)
			}
			if r.Has(permission.FindingsVerify) != tc.admin {
				t.Errorf("a permission not held = %v, want %v", r.Has(permission.FindingsVerify), tc.admin)
			}
			if tc.f.reads != tc.reads {
				t.Errorf("%d reads, want %d", tc.f.reads, tc.reads)
			}
		})
	}
}

func TestCheck_LostRightsAreRefusedAtOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		f      *fake
		reason Reason
	}{
		"not active":          {&fake{inactive: true}, ReasonPersonInactive},
		"removed in between":  {&fake{gone: true}, ReasonPersonInactive},
		"one permission gone": {&fake{role: tenantdom.RoleViewer, perms: []string{"findings:bulk_update"}}, ReasonPermissionLost},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, r, err := checker(tc.f).Check(context.Background(), work(permission.FindingsBulkUpdate, permission.FindingsStatus))
			lost, ok := AsRefusal(err)
			if !ok || lost.Reason != tc.reason || errors.Is(err, ErrUnread) || !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("err = %v, want the refusal %s", err, tc.reason)
			}
			if ctx.Value(boundKey{}) != nil || r.Admin || r.Permissions != nil {
				t.Error("a refusal gave rights")
			}
			if tc.f.reads > 3 {
				t.Errorf("%d reads: a refusal was tried again", tc.f.reads)
			}
		})
	}
	if _, _, err := checker(&fake{role: tenantdom.RoleOwner}).Check(context.Background(), Work{TenantID: shared.NewID()}); err == nil {
		t.Error("work of nobody was allowed")
	}
}

func TestCheck_AReadErrorIsNotALoss(t *testing.T) {
	down := errors.New("connection refused")
	for name, f := range map[string]*fake{
		"membership":  {role: tenantdom.RoleViewer, perms: []string{"findings:status"}, active: []error{down}},
		"role":        {role: tenantdom.RoleViewer, perms: []string{"findings:status"}, role2: []error{down, down}},
		"permissions": {role: tenantdom.RoleViewer, perms: []string{"findings:status"}, prm: []error{down}},
	} {
		if _, _, err := checker(f).Check(context.Background(), work(permission.FindingsStatus)); err != nil {
			t.Errorf("%s: a read that works again = %v, want allowed", name, err)
		}
	}
	f := &fake{role: tenantdom.RoleOwner, active: []error{down, down, down}}
	ctx, _, err := checker(f).Check(context.Background(), work())
	if _, refused := AsRefusal(err); refused || !errors.Is(err, ErrUnread) || ctx.Value(boundKey{}) != nil {
		t.Errorf("still down = %v, want ErrUnread and no rights", err)
	}
	if err.Error() != ErrUnread.Error() || !errors.Is(Cause(err), down) {
		t.Errorf("text %q, cause %v; want the fixed text, and the cause for the log only", err, Cause(err))
	}
	if f.reads != 3 {
		t.Errorf("%d reads, want 3", f.reads)
	}
	// The end of the job's time ends the waiting too.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	c := checker(&fake{active: []error{down, down}})
	c.SetRetryWaits(time.Hour)
	if _, _, err := c.Check(ended, work()); !errors.Is(err, ErrUnread) || !errors.Is(err, context.Canceled) {
		t.Errorf("ended = %v", err)
	}
	for _, c := range []*Checker{nil, New(nil, nil, nil, nil)} {
		if _, _, err := c.Check(context.Background(), work()); !errors.Is(err, ErrUnread) {
			t.Errorf("not configured = %v, want ErrUnread", err)
		}
	}
}
