package tenant

import (
	"context"
	"errors"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Which changes of the two-factor rule newly ask someone for something.
func TestTightensTwoFactor(t *testing.T) {
	type sec = tenantdom.SecuritySettings
	for name, tc := range map[string]struct {
		before, after sec
		want          bool
	}{
		"everyone":                      {sec{}, sec{MFARequired: true}, true},
		"administrators":                {sec{}, sec{MFARequiredForAdmins: true}, true},
		"administrators to everyone":    {sec{MFARequiredForAdmins: true}, sec{MFARequired: true, MFARequiredForAdmins: true}, true},
		"administrators under everyone": {sec{MFARequired: true}, sec{MFARequired: true, MFARequiredForAdmins: true}, false},
		"proof while required":          {sec{MFARequired: true}, sec{MFARequired: true, SSORequireMFAEvidence: true}, true},
		"proof while not required":      {sec{}, sec{SSORequireMFAEvidence: true}, false},
		"turned off":                    {sec{MFARequired: true}, sec{}, false},
		"unchanged":                     {sec{MFARequired: true}, sec{MFARequired: true}, false},
	} {
		if got := tightensTwoFactor(tc.before, tc.after); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestEndAccess(t *testing.T) {
	s := &TenantService{logger: logger.NewNop()}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	out := s.endAccess(gone, shared.NewID(), auditapp.AuditContext{}, "Rule", func(ctx context.Context, _ shared.ID) (int, int, error) {
		calls++
		if err := ctx.Err(); err != nil {
			t.Errorf("stopped with the request: %v", err)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no time limit")
		}
		if calls < 2 {
			return 0, 0, errors.New("busy")
		}
		return 3, 1, nil
	})
	if calls != 2 || out.Connections != 3 || out.APIKeys != 1 || out.Failed {
		t.Errorf("%d calls, %+v; want a second try that succeeds", calls, out)
	}
	if out = s.endAccess(gone, shared.NewID(), auditapp.AuditContext{}, "Rule", func(context.Context, shared.ID) (int, int, error) {
		return 0, 0, errors.New("down")
	}); !out.Failed {
		t.Error("a lasting failure was not reported")
	}
}
