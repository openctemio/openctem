package postgres

// Lists read page by page and sorted by a time: rows of the same moment need
// a second key. Without one the database may order them differently for every
// page, and a row shows on two pages or on none.

import (
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ioc"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func TestPagedLists_RowsOfOneMomentShowOnce_DB(t *testing.T) {
	const rows, perPage = 60, 7
	f := newRunTasksFixture(t)
	pg := &DB{DB: f.db}
	finding := seedPlainFinding(f.ctx, t, f.db, f.tenant)
	findingID, err := shared.IDFromString(finding)
	if err != nil {
		t.Fatal(err)
	}
	reader := shared.NewID()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	tenant := f.tenant.String()
	exec(`INSERT INTO iocs (tenant_id, ioc_type, value, value_normalized, last_seen_at)
		SELECT $1, 'domain', 'n' || n || '.example.com', 'n' || n || '.example.com', '2026-01-02' FROM generate_series(1, $2::int) n`, tenant, rows)
	var indicator string
	if err := f.db.QueryRowContext(f.ctx, `SELECT id FROM iocs WHERE tenant_id = $1 LIMIT 1`, tenant).Scan(&indicator); err != nil {
		t.Fatal(err)
	}
	indicatorID, err := shared.IDFromString(indicator)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO ioc_matches (tenant_id, ioc_id, matched_at)
		SELECT $1, $2, '2026-01-02' FROM generate_series(1, $3::int)`, tenant, indicator, rows)
	// Only the last 30 days are listed; now() is one value for a statement.
	exec(`INSERT INTO notifications (tenant_id, notification_type, title, created_at)
		SELECT $1, 'system_alert', 'n' || n, now() FROM generate_series(1, $2::int) n`, tenant, rows)
	exec(`INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, created_at)
		SELECT gen_random_uuid(), $1, $2, 'comment_added', '2026-01-02' FROM generate_series(1, $3::int)`, tenant, finding, rows)
	exec(`INSERT INTO commands (id, tenant_id, type, status, payload, is_platform_job, created_at)
		SELECT gen_random_uuid(), $1, 'scan', 'pending', '{}', TRUE, '2026-01-02' FROM generate_series(1, $2::int)`, tenant, rows)
	exec(`INSERT INTO audit_logs (id, tenant_id, actor_email, action, resource_type, result, severity, message, logged_at)
		SELECT gen_random_uuid(), $1, 'x@example.com', 'settings.updated', 'settings', 'success', 'low', 'm', '2026-01-02' FROM generate_series(1, $2::int)`, tenant, rows)
	operator := tenant + "@example.com"
	exec(`INSERT INTO admin_audit_logs (id, admin_email, action, created_at)
		SELECT gen_random_uuid(), $1, 'settings.updated', '2026-01-02' FROM generate_series(1, $2::int)`, operator, rows)
	for range rows {
		seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	}
	exec(`UPDATE scan_runs SET created_at = '2026-01-02' WHERE scan_id = $1`, f.scan.String())

	iocs, notes, acts := NewIOCRepository(pg), NewNotificationRepository(pg), NewFindingActivityRepository(pg)
	matchIDs := func(found []ioc.MatchDetail, err error) ([]shared.ID, error) {
		return idsOf(found, func(m ioc.MatchDetail) shared.ID { return m.ID }), err
	}
	activityID := func(a *vulnerability.FindingActivity) shared.ID { return a.ID() }
	commandID := func(c *command.Command) shared.ID { return c.ID }

	auditPage := func(sortBy, order string) func(page int) ([]shared.ID, error) {
		return func(page int) ([]shared.ID, error) {
			found, err := NewAuditRepository(pg).List(f.ctx, audit.Filter{TenantID: &f.tenant, SortBy: sortBy, SortOrder: order}, pagination.New(page, perPage))
			return idsOf(found.Data, func(a *audit.AuditLog) shared.ID { return a.ID() }), err
		}
	}

	for name, read := range map[string]func(page int) ([]shared.ID, error){
		"indicators": func(page int) ([]shared.ID, error) {
			found, err := iocs.ListByTenant(f.ctx, f.tenant, perPage, (page-1)*perPage)
			return idsOf(found, func(i *ioc.Indicator) shared.ID { return i.ID }), err
		},
		"matches of an indicator": func(page int) ([]shared.ID, error) {
			return matchIDs(iocs.ListMatchesByIOC(f.ctx, f.tenant, indicatorID, perPage, (page-1)*perPage, nil))
		},
		"matches": func(page int) ([]shared.ID, error) {
			return matchIDs(iocs.ListMatchesByTenant(f.ctx, f.tenant, perPage, (page-1)*perPage, nil))
		},
		"notifications": func(page int) ([]shared.ID, error) {
			found, err := notes.List(f.ctx, f.tenant, reader, notification.ListFilter{}, pagination.New(page, perPage))
			return idsOf(found.Data, func(n *notification.Notification) shared.ID { return n.ID() }), err
		},
		"activity of a finding": func(page int) ([]shared.ID, error) {
			found, err := acts.ListByFinding(f.ctx, findingID, f.tenant, vulnerability.FindingActivityFilter{}, pagination.New(page, perPage))
			return idsOf(found.Data, activityID), err
		},
		"activity": func(page int) ([]shared.ID, error) {
			found, err := acts.ListByTenant(f.ctx, f.tenant, vulnerability.FindingActivityFilter{}, pagination.New(page, perPage))
			return idsOf(found.Data, activityID), err
		},
		"runs of a scan": func(page int) ([]shared.ID, error) {
			found, _, err := f.runs.ListByScanID(f.ctx, f.scan, page, perPage)
			ids := make([]shared.ID, 0, len(found))
			for _, run := range found {
				ids = append(ids, run.ID)
			}
			return ids, err
		},
		"audit log":                         auditPage("", ""),
		"audit log, id upwards":             auditPage("logged_at", "asc"),
		"audit log by action":               auditPage("action", "asc"),
		"audit log by action, id upwards":   auditPage("action", "desc"),
		"audit log by result":               auditPage("result", "desc"),
		"audit log by result, id upwards":   auditPage("result", "asc"),
		"audit log by severity":             auditPage("severity", "desc"),
		"audit log by severity, ascending":  auditPage("severity", "asc"),
		"audit log by resource":             auditPage("resource_type", "desc"),
		"audit log by resource, id upwards": auditPage("resource_type", "asc"),
		"audit log of the platform": func(page int) ([]shared.ID, error) {
			found, err := NewAuditLogRepository(pg).List(f.ctx, admin.AuditLogFilter{AdminEmail: operator}, pagination.New(page, perPage))
			return idsOf(found.Data, func(a *admin.AuditLog) shared.ID { return a.ID }), err
		},
		"commands": func(page int) ([]shared.ID, error) {
			found, err := f.cmds.List(f.ctx, command.Filter{TenantID: &f.tenant}, pagination.New(page, perPage))
			return idsOf(found.Data, commandID), err
		},
		"platform jobs": func(page int) ([]shared.ID, error) {
			found, err := f.cmds.ListPlatformJobsByTenant(f.ctx, f.tenant, pagination.New(page, perPage))
			return idsOf(found.Data, commandID), err
		},
		"platform jobs of every tenant": func(page int) ([]shared.ID, error) {
			found, err := f.cmds.ListPlatformJobsAdmin(f.ctx, nil, &f.tenant, nil, pagination.New(page, perPage))
			return idsOf(found.Data, commandID), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got []shared.ID
			for page := 1; page <= rows/perPage+1; page++ {
				ids, err := read(page)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, ids...)
			}
			seen := map[shared.ID]int{}
			for _, id := range got {
				seen[id]++
			}
			if len(got) != rows || len(seen) != rows {
				t.Fatalf("the pages hold %d rows, %d different ones; want each of %d once", len(got), len(seen), rows)
			}
			if strings.HasSuffix(name, "id upwards") {
				slices.Reverse(got)
			}
			if !slices.IsSortedFunc(got, func(a, b shared.ID) int { return strings.Compare(b.String(), a.String()) }) {
				t.Fatal("rows that tie are not in the order of their id")
			}
		})
	}
}

func idsOf[T any](rows []T, id func(T) shared.ID) []shared.ID {
	ids := make([]shared.ID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, id(row))
	}
	return ids
}
