package widgets

import (
	"context"
	"testing"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The dashboard says what its figures leave out, only when there is
// something, and only to a reader of findings.
func TestOutOfScopeLine(t *testing.T) {
	facts := &ctemFacts{outOfScope: dashboard.OutOfScopeCounts{Open: 7, Critical: 2}}
	s := NewService(nil, nil, facts, nil)
	scope := dashboard.ReadScope{TenantID: shared.NewID()}
	v, err := s.outOfScope(context.Background(), scope)
	if err != nil || v == nil || v.Open != 7 || v.Critical != 2 ||
		v.Drill != "/findings?informational=true&out_of_scope=only&state=open" {
		t.Fatalf("line %+v (%v)", v, err)
	}
	facts.outOfScope = dashboard.OutOfScopeCounts{}
	if none, err := s.outOfScope(context.Background(), scope); none != nil || err != nil {
		t.Fatalf("nothing hidden: %+v (%v), want no line", none, err)
	}

	reads := func(p permission.Permission) dashboardapp.Caller {
		return dashboardapp.Caller{Has: func(x string) bool { return x == p.String() }}
	}
	d := &DashboardData{OutOfScope: v}
	maskForbidden(d, reads(permission.FindingsRead))
	if d.OutOfScope == nil {
		t.Fatal("a reader of findings must see the line")
	}
	maskForbidden(d, reads(permission.AssetsRead))
	if d.OutOfScope != nil {
		t.Fatal("a caller who may not read findings sees the line")
	}
}
