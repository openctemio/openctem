package audit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/audit/chainclassify/chaintest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What the chain check still finds: a changed row, a deleted row and a broken
// link, for both hash versions, on an organization's chain and on the system
// chain. DB-gated; the tampering needs a superuser connection.

// breakReasons maps audit log id to the reason VerifyChain gives for it.
func breakReasons(ctx context.Context, t *testing.T, svc *auditapp.AuditService, chain shared.ID) map[string]string {
	t.Helper()
	res, err := svc.VerifyChain(ctx, chain, 0)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	out := map[string]string{}
	for _, b := range res.Breaks {
		out[b.AuditLogID] = b.Reason
	}
	return out
}

func tamper(ctx context.Context, t *testing.T, db *postgres.DB, q string, args ...any) {
	t.Helper()
	if err := tamperChain(ctx, db, q, args...); err != nil {
		t.Fatalf("tamper: %v", err)
	}
}

// findsTampering changes, removes and unlinks rows among six entries of a
// chain and checks each is reported.
func findsTampering(ctx context.Context, t *testing.T, db *postgres.DB, svc *auditapp.AuditService, chain shared.ID, ids []string) {
	t.Helper()
	got := breakReasons(ctx, t, svc, chain)
	for _, id := range ids {
		if got[id] != "" {
			t.Fatalf("untouched entry %s reported as %s", id, got[id])
		}
	}

	// Entry 0: the row is changed. Entry 2: the row is deleted. Entry 4: the
	// entry and its row are removed, which leaves entry 5 unlinked.
	tamper(ctx, t, db, `UPDATE audit_logs SET action = 'forged.action' WHERE id = $1`, ids[0])
	tamper(ctx, t, db, `DELETE FROM audit_logs WHERE id = $1`, ids[2])
	tamper(ctx, t, db, `DELETE FROM audit_log_chain WHERE audit_log_id = $1`, ids[4])
	tamper(ctx, t, db, `DELETE FROM audit_logs WHERE id = $1`, ids[4])

	got = breakReasons(ctx, t, svc, chain)
	want := map[string]string{
		ids[0]: "hash_mismatch",
		ids[2]: "audit_log_missing",
		ids[5]: "prev_hash_mismatch",
	}
	for _, id := range ids {
		if got[id] != want[id] {
			t.Errorf("entry %s: reason %q, want %q", id, got[id], want[id])
		}
	}
	rep, err := svc.ClassifyChain(ctx, chain)
	if err != nil || rep.Counts.SourceMissing == 0 || rep.Counts.Unexplained == 0 || rep.Counts.LinkBroken == 0 ||
		rep.RebaselineAllowed() {
		t.Errorf("classification of a tampered chain: %+v err=%v", rep, err)
	}
	if _, err := svc.RebaselineChain(ctx, chain, auditapp.AuditContext{}); err == nil {
		t.Error("a chain with a deleted row was re-signed")
	}
}

func resignV1(ctx context.Context, t *testing.T, chain shared.ID) {
	t.Helper()
	if _, err := chaintest.Resign(ctx, testdb.OpenAdmin(t), chain.String()); err != nil {
		t.Fatalf("re-sign as version 1: %v", err)
	}
}

var hashVersions = []struct {
	name    string
	version int
}{{"v1", auditdom.ChainHashV1}, {"v2", auditdom.ChainHashV2}}

func TestChainCheck_FindsTamperingOnAnOrganizationChain(t *testing.T) {
	for _, v := range hashVersions {
		t.Run(v.name, func(t *testing.T) {
			ctx := context.Background()
			db := openAuditDB(t)
			svc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
			tenant, _ := seedRebaselineTenant(ctx, t, db)
			logTenantEvents(ctx, t, svc, tenant, 6)
			if v.version == auditdom.ChainHashV1 {
				resignV1(ctx, t, tenant)
			}
			var ids []string
			for _, r := range readChain(ctx, t, db, tenant) {
				ids = append(ids, r.AuditLogID)
			}
			findsTampering(ctx, t, db, svc, tenant, ids)
		})
	}
}

func TestChainCheck_FindsTamperingOnTheSystemChain(t *testing.T) {
	for _, v := range hashVersions {
		t.Run(v.name, func(t *testing.T) {
			ctx := context.Background()
			db := openAuditDB(t)
			svc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
			var ids []string
			for range 6 {
				ids = append(ids, logSystemAuthEvent(ctx, t, db))
			}
			// The system chain is shared by the tests: take the tampered tail
			// off it again.
			t.Cleanup(func() {
				for _, id := range ids {
					tamper(context.Background(), t, db, `DELETE FROM audit_log_chain WHERE audit_log_id = $1`, id)
					tamper(context.Background(), t, db, `DELETE FROM audit_logs WHERE id = $1`, id)
				}
			})
			if v.version == auditdom.ChainHashV1 {
				resignV1(ctx, t, auditdom.SystemChainTenantID)
			}
			findsTampering(ctx, t, db, svc, auditdom.SystemChainTenantID, ids)
		})
	}
}

// A chain entry that points at another organization's audit row is reported
// as missing, and nothing of that row is read.
func TestChainCheck_AnotherOrganizationsRowIsMissing(t *testing.T) {
	ctx := context.Background()
	db := openAuditDB(t)
	repo := postgres.NewAuditRepository(db)
	svc := auditapp.NewAuditService(repo, logger.NewNop())
	tenant, _ := seedRebaselineTenant(ctx, t, db)
	other, _ := seedRebaselineTenant(ctx, t, db)
	logTenantEvents(ctx, t, svc, tenant, 1)
	const secret = "other-organization-resource"
	if err := svc.LogEvent(ctx, auditapp.AuditContext{TenantID: other.String()},
		auditapp.NewSuccessEvent(auditdom.ActionSettingsUpdated, auditdom.ResourceTypeSettings, secret)); err != nil {
		t.Fatal(err)
	}
	foreign := readChain(ctx, t, db, other)[0].AuditLogID
	own := readChain(ctx, t, db, tenant)[0].AuditLogID

	tamper(ctx, t, db, `DELETE FROM audit_log_chain WHERE audit_log_id = $1`, foreign)
	tamper(ctx, t, db, `UPDATE audit_log_chain SET audit_log_id = $2 WHERE audit_log_id = $1`, own, foreign)

	if got := breakReasons(ctx, t, svc, tenant); got[foreign] != "audit_log_missing" {
		t.Fatalf("breaks = %v, want %s audit_log_missing", got, foreign)
	}
	entries, err := repo.ListChainEntries(ctx, tenant, 0, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %+v err=%v", entries, err)
	}
	read, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{secret, string(auditdom.ActionSettingsUpdated)} {
		if strings.Contains(string(read), content) {
			t.Fatalf("the entry carries the other organization's %q: %s", content, read)
		}
	}
}

// The system chain's rows have no organization; a rebaseline reads them like
// any other chain's.
func TestRebaselineChain_SystemChainReadsItsRows(t *testing.T) {
	ctx := context.Background()
	db := openAuditDB(t)
	svc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
	logSystemAuthEvent(ctx, t, db)

	rep, err := svc.ClassifyChain(ctx, auditdom.SystemChainTenantID)
	if err != nil || rep.Counts.SourceMissing != 0 {
		t.Fatalf("classify: %+v err=%v", rep, err)
	}
	_, err = svc.RebaselineChain(ctx, auditdom.SystemChainTenantID, auditapp.AuditContext{})
	// Other tests share this chain and may have left breaks in it: then the
	// rebaseline must refuse.
	if allowed := rep.RebaselineAllowed(); allowed != (err == nil) {
		t.Fatalf("rebaseline allowed = %v, err = %v, counts %+v", allowed, err, rep.Counts)
	}
}
