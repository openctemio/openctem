package audit_test

import (
	"context"
	"errors"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/internal/testdb/sqlcount"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// How the chain check reads: the audit rows come with the page of chain
// entries, and a read that fails is an error, never a sign of tampering.
// DB-gated like the other chain tests.

// The statements of a check do not grow with the number of entries.
func TestChainCheck_StatementsDoNotGrowWithTheChain(t *testing.T) {
	ctx := context.Background()
	db := openAuditDB(t)
	svc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
	tenant, _ := seedRebaselineTenant(ctx, t, db)
	logTenantEvents(ctx, t, svc, tenant, 50)

	var counter sqlcount.Counter
	raw, err := sqlcount.Open(testdb.URL(), &counter)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	counted := auditapp.NewAuditService(postgres.NewAuditRepository(&postgres.DB{DB: raw}), logger.NewNop())

	res, err := counted.VerifyChain(ctx, tenant, 0)
	if err != nil || !res.OK || res.Verified != 50 {
		t.Fatalf("verify: %+v err=%v", res, err)
	}
	// The retention anchor and one page.
	if n := counter.Snapshot().Statements; n > 2 {
		t.Fatalf("verifying 50 entries took %d statements, want 2", n)
	}
	counter.Reset()
	rep, err := counted.ClassifyChain(ctx, tenant)
	if err != nil || rep.Counts.Verifies != 50 {
		t.Fatalf("classify: %+v err=%v", rep, err)
	}
	if n := counter.Snapshot().Statements; n > 2 {
		t.Fatalf("classifying 50 entries took %d statements, want 2", n)
	}
}

var errReadFailed = errors.New("connection reset by peer")

// failingReads is the real repository with reads that fail.
type failingReads struct {
	*postgres.AuditRepository
	rows, pages bool
}

func (r failingReads) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*auditdom.AuditLog, error) {
	if r.rows {
		return nil, errReadFailed
	}
	return r.AuditRepository.GetByTenantAndID(ctx, tenantID, id)
}

func (r failingReads) GetSystemByID(ctx context.Context, id shared.ID) (*auditdom.AuditLog, error) {
	if r.rows {
		return nil, errReadFailed
	}
	return r.AuditRepository.GetSystemByID(ctx, id)
}

func (r failingReads) ListChainEntries(ctx context.Context, tenantID shared.ID, after int64, limit int) ([]auditdom.ChainEntry, error) {
	if r.pages {
		return nil, errReadFailed
	}
	return r.AuditRepository.ListChainEntries(ctx, tenantID, after, limit)
}

func TestChainCheck_AFailingReadIsNotABreak(t *testing.T) {
	ctx := context.Background()
	db := openAuditDB(t)
	repo := postgres.NewAuditRepository(db)
	svc := auditapp.NewAuditService(repo, logger.NewNop())
	tenant, admin := seedRebaselineTenant(ctx, t, db)
	logTenantEvents(ctx, t, svc, tenant, 3)

	// Single audit rows cannot be read: the check does not depend on them.
	noRows := auditapp.NewAuditService(failingReads{AuditRepository: repo, rows: true}, logger.NewNop())
	res, err := noRows.VerifyChain(ctx, tenant, 0)
	if err != nil || !res.OK || res.Verified != 3 {
		t.Fatalf("verify with failing row reads: %+v err=%v", res, err)
	}
	rep, err := noRows.ClassifyChain(ctx, tenant)
	if err != nil || rep.Counts.SourceMissing != 0 {
		t.Fatalf("classify with failing row reads: %+v err=%v", rep, err)
	}

	// The page itself cannot be read: an error, and no result with breaks.
	noPages := auditapp.NewAuditService(failingReads{AuditRepository: repo, pages: true}, logger.NewNop())
	if res, err := noPages.VerifyChain(ctx, tenant, 0); !errors.Is(err, errReadFailed) || res != nil {
		t.Fatalf("verify with a failing page: %+v err=%v", res, err)
	}
	if rep, err := noPages.ClassifyChain(ctx, tenant); !errors.Is(err, errReadFailed) || rep != nil {
		t.Fatalf("classify with a failing page: %+v err=%v", rep, err)
	}
	if out, err := noPages.RebaselineChain(ctx, tenant, auditapp.AuditContext{ActorID: admin.String()}); !errors.Is(err, errReadFailed) || out != nil {
		t.Fatalf("rebaseline with a failing page: %+v err=%v", out, err)
	}

	// A rebaseline does not depend on single rows either.
	if out, err := noRows.RebaselineChain(ctx, tenant, auditapp.AuditContext{ActorID: admin.String()}); err != nil || out.EntriesRewritten != 0 {
		t.Fatalf("rebaseline with failing row reads: %+v err=%v", out, err)
	}
}
