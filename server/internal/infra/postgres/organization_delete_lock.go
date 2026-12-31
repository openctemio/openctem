package postgres

// Deleting an organization and the background workers that process its assets
// (docs/architecture/asset-ports.md, "Deleting an organization").
//
// A worker takes rows out of its queue and then, in the same transaction,
// writes rows that belong to an asset or the organization. Deleting the
// organization goes the other way: it holds the organization and its assets
// and then removes the queue rows. When the two met, each waited for the other
// and Postgres aborted one (40P01).
//
// Both now take one lock per organization before anything else: a worker
// shares it with other workers and holds it for its batch, a deletion holds it
// alone. A deletion waits for the batches that run (each statement of a batch
// is bounded); a worker never waits: it leaves an organization that is being
// deleted for later, so the others are not held back, and its rows stay queued
// in case the deletion fails.
//
// The workers with this shape are the ones over organizationQueues. The other
// queues (asset_risk_queue, finding_priority_queue, threat_alert_queue,
// vuln_match_queue, asset_enrichment_requests) are claimed by one statement
// that commits by itself, so nobody waits while holding their rows.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"
)

// Both statements take the same lock: its key is written the same way in each.
const (
	lockOrganizationSQL = `SELECT pg_advisory_xact_lock(hashtextextended('organization_delete:' || $1::text, 0))`
	tryShareSQL         = `pg_try_advisory_xact_lock_shared(hashtextextended('organization_delete:' || t.id::text, 0))`
)

// The asset work queues.
const (
	assetPortQueue   = "asset_port_queue"
	assetDomainQueue = "asset_domain_queue"
)

// organizationQueues are the queue tables whose workers write in the
// transaction that claims, in the order a deletion clears them.
var organizationQueues = []string{assetPortQueue, assetDomainQueue, "dash_dirty_assets", "dash_dirty_parked"}

// lockOrganizationForDelete waits for the batches that process the
// organization and keeps new ones out until tx ends.
func lockOrganizationForDelete(ctx context.Context, tx *sql.Tx, tenantID string) error {
	if _, err := tx.ExecContext(ctx, lockOrganizationSQL, tenantID); err != nil {
		return fmt.Errorf("lock organization for deletion: %w", err)
	}
	return nil
}

// shareOrganizations takes the shared lock of each organization until tx ends
// and returns the ones it got; the others are being deleted. It never waits.
func shareOrganizations(ctx context.Context, tx *sql.Tx, tenantIDs []string) ([]string, error) {
	var got pq.StringArray
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(array_agg(l.id) FILTER (WHERE l.ok), '{}')
		FROM (SELECT t.id, `+tryShareSQL+` AS ok
		      FROM unnest($1::text[]) AS t(id) OFFSET 0) l`, pq.Array(tenantIDs)).Scan(&got); err != nil {
		return nil, fmt.Errorf("share organizations: %w", err)
	}
	return got, nil
}

// shareOrganization is shareOrganizations for one organization.
func shareOrganization(ctx context.Context, tx *sql.Tx, tenantID string) (bool, error) {
	got, err := shareOrganizations(ctx, tx, []string{tenantID})
	return len(got) == 1, err
}

// dueOrganizationsSQL lists, per asset queue, the organizations of its oldest
// due rows, without the ones in $2. The tables are fixed here, never caller
// text.
var dueOrganizationsSQL = map[string]string{
	assetPortQueue: `SELECT DISTINCT tenant_id::text FROM (SELECT tenant_id FROM asset_port_queue
		WHERE enqueued_at <= now() AND tenant_id <> ALL($2::uuid[]) ORDER BY enqueued_at LIMIT $1) h`,
	assetDomainQueue: `SELECT DISTINCT tenant_id::text FROM (SELECT tenant_id FROM asset_domain_queue
		WHERE enqueued_at <= now() AND tenant_id <> ALL($2::uuid[]) ORDER BY enqueued_at LIMIT $1) h`,
}

// shareDueOrganizations shares the organizations a batch of limit rows of
// queue is about to claim from and returns them. It looks past the ones that
// are being deleted, so their rows at the head never stop the queue.
func shareDueOrganizations(ctx context.Context, tx *sql.Tx, queue string, limit int) ([]string, error) {
	query, known := dueOrganizationsSQL[queue]
	if !known {
		return nil, fmt.Errorf("share due organizations: unknown queue %q", queue)
	}
	deleting := []string{}
	for {
		due, err := organizationIDs(ctx, tx, query, limit, pq.Array(deleting))
		if err != nil {
			return nil, fmt.Errorf("list due organizations of %s: %w", queue, err)
		}
		if len(due) == 0 {
			return nil, nil
		}
		got, err := shareOrganizations(ctx, tx, due)
		if err != nil || len(got) > 0 {
			return got, err
		}
		deleting = append(deleting, due...)
	}
}

func organizationIDs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// clearOrganizationQueues removes the organization's queue rows before its
// assets go. With the lock held no worker has any of them.
func clearOrganizationQueues(ctx context.Context, tx *sql.Tx, tenantID string) error {
	for _, table := range organizationQueues {
		//nolint:gosec // G202: table comes from organizationQueues
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE tenant_id = $1`, tenantID); err != nil {
			return fmt.Errorf("clear %s: %w", table, err)
		}
	}
	return nil
}

// isDeadlockError reports whether Postgres aborted the transaction to end a
// deadlock: nothing was changed, and the same work can be tried again.
func isDeadlockError(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "40P01"
}

// organizationReferrer is a table whose rows keep other rows of the
// organization from being deleted (a key that blocks), and the statement that
// lets go of them.
type organizationReferrer struct{ table, release string }

// organizationReferrers are released before the organization goes. Deleting
// the organization reaches these rows only through another table (a sensor, a
// run, a team, a workflow), and what they refer to directly. Postgres fires
// those cascades by name, and a name ends in an object number compared as text
// (..._103529 comes before ..._96395): on a server that has run for long the
// pool can go before the sensor that uses it, and its key then refuses the
// whole deletion. The keys stay as they are: a pool, a role or a tool in use is
// still not deleted on its own. TestOrganizationDelete_NoUnhandledBlockingKey
// finds a new key of this kind.
var organizationReferrers = []organizationReferrer{
	{"proxy_sensor_assignments", `DELETE FROM proxy_sensor_assignments WHERE tenant_id = $1`},
	{"scan_run_scope_snapshots", `DELETE FROM scan_run_scope_snapshots WHERE tenant_id = $1`},
	{"group_role_bindings", `DELETE FROM group_role_bindings WHERE tenant_id = $1`},
	// The step stays until its workflow goes: deleting it here would take its
	// runs along one by one.
	{"scan_workflow_steps", `UPDATE scan_workflow_steps s SET tool_id = NULL FROM scan_workflows w
		WHERE w.tenant_id = $1 AND s.scan_workflow_id = w.id AND s.tool_id IS NOT NULL`},
}

// endOrganizationSignIns revokes the sessions the organization's identity
// provider issued. Their issuer is cleared with the organization, and a
// federated session without one is the account's own social sign-in, which
// these never were. The organization's row is locked first, as the deletion
// that follows does, so a sign-in in progress is committed and seen, or
// refused by the row being gone.
func endOrganizationSignIns(ctx context.Context, tx *sql.Tx, tenantID string) error {
	for _, q := range []string{
		`SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`,
		`UPDATE sessions SET status = 'revoked', updated_at = NOW() WHERE idp_tenant_id = $1 AND status = 'active'`,
	} {
		if _, err := tx.ExecContext(ctx, q, tenantID); err != nil {
			return fmt.Errorf("end the organization's sign-ins: %w", err)
		}
	}
	return nil
}

// releaseOrganizationReferrers runs the statements of organizationReferrers.
func releaseOrganizationReferrers(ctx context.Context, tx *sql.Tx, tenantID string) error {
	for _, r := range organizationReferrers {
		if _, err := tx.ExecContext(ctx, r.release, tenantID); err != nil {
			return fmt.Errorf("release %s: %w", r.table, err)
		}
	}
	return nil
}
