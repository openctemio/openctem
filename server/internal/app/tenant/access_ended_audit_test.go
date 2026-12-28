package tenant

import (
	"context"
	"errors"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type keptAudit struct {
	audit.Repository
	logs []*audit.AuditLog
}

func (k *keptAudit) Create(_ context.Context, l *audit.AuditLog) error {
	k.logs = append(k.logs, l)
	return nil
}

func (*keptAudit) ChainsInDatabase() bool { return true }

// A rule that ended nothing is not a high entry; one that ended something, or
// could not, is.
func TestEndAccessSeverity(t *testing.T) {
	for name, tc := range map[string]struct {
		connections, keys int
		err               error
		high              bool
	}{
		"nothing":     {0, 0, nil, false},
		"connections": {2, 0, nil, true},
		"keys":        {0, 1, nil, true},
		"failed":      {0, 0, errors.New("down"), true},
	} {
		t.Run(name, func(t *testing.T) {
			kept := &keptAudit{}
			s := &TenantService{logger: logger.NewNop(), auditService: auditapp.NewAuditService(kept, logger.NewNop())}
			s.endAccess(context.Background(), shared.NewID(), auditapp.AuditContext{}, "Rule", func(context.Context, shared.ID) (int, int, error) {
				return tc.connections, tc.keys, tc.err
			})
			if len(kept.logs) != 1 {
				t.Fatalf("%d entries, want 1", len(kept.logs))
			}
			if got := kept.logs[0].Severity(); (got == audit.SeverityHigh) != tc.high {
				t.Errorf("severity %s, want high: %v", got, tc.high)
			}
		})
	}
}
