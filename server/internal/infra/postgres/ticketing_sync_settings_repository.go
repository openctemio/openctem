package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
)

// TicketingSyncSettingsRepository stores the switches of a ticketing
// connection (ticketing_sync_settings).
type TicketingSyncSettingsRepository struct{ db *DB }

// NewTicketingSyncSettingsRepository creates the repository.
func NewTicketingSyncSettingsRepository(db *DB) *TicketingSyncSettingsRepository {
	return &TicketingSyncSettingsRepository{db: db}
}

var _ ticketsync.Repository = (*TicketingSyncSettingsRepository)(nil)

// Get returns the connection's settings; without a row, all off.
func (r *TicketingSyncSettingsRepository) Get(ctx context.Context, tenantID, integrationID shared.ID) (ticketsync.Settings, error) {
	st := ticketsync.Settings{TenantID: tenantID, IntegrationID: integrationID}
	err := r.db.QueryRowContext(ctx, `
		SELECT finding_follows_ticket, ticket_follows_finding, ticket_follows_unmapped, check_result_comments, updated_at FROM ticketing_sync_settings
		WHERE tenant_id = $1 AND integration_id = $2`, tenantID.String(), integrationID.String()).
		Scan(&st.FindingFollowsTicket, &st.TicketFollowsFinding, &st.TicketFollowsUnmapped, &st.CheckResultComments, &st.UpdatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, fmt.Errorf("read ticketing sync settings: %w", err)
	}
	return st, nil
}

// TicketFollowers says what the organization's connections do to linked
// tickets when a finding changes.
type TicketFollowers struct {
	// Moves: a connection moves tickets with their findings.
	Moves bool
	// Comments: a connection writes the result of a check on the ticket.
	Comments bool
	// GitHub: a GitHub connection is there; it opens and closes linked
	// issues with their findings without a switch of its own.
	GitHub bool
}

// TicketFollowers reads them.
func (r *TicketingSyncSettingsRepository) TicketFollowers(ctx context.Context, tenantID shared.ID) (TicketFollowers, error) {
	var f TicketFollowers
	if err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM ticketing_sync_settings WHERE tenant_id = $1 AND ticket_follows_finding),
		       EXISTS (SELECT 1 FROM ticketing_sync_settings WHERE tenant_id = $1 AND check_result_comments),
		       EXISTS (SELECT 1 FROM integrations WHERE tenant_id = $1 AND provider = 'github' AND status = 'connected')`,
		tenantID.String()).Scan(&f.Moves, &f.Comments, &f.GitHub); err != nil {
		return f, fmt.Errorf("read what linked tickets follow: %w", err)
	}
	return f, nil
}

// AnyTaskTicketOf reports whether one of the findings is in a remediation task
// with a ticket of its own that is told the state of the task.
func (r *TicketingSyncSettingsRepository) AnyTaskTicketOf(ctx context.Context, tenantID shared.ID, findings []shared.ID) (bool, error) {
	var any bool
	if err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1
		  FROM remediation_task_members m
		  JOIN ticket_links l ON l.tenant_id = m.tenant_id AND l.task_id = m.task_id AND l.state = 'active' AND l.role = 'own'
		  JOIN integrations i ON i.tenant_id = l.tenant_id AND i.id = l.integration_id AND i.status = 'connected'
		 WHERE m.tenant_id = $1 AND m.finding_id = ANY($2::uuid[]) AND m.left_at IS NULL AND m.role = 'primary')`,
		tenantID.String(), pq.Array(sharedIDStrings(findings))).Scan(&any); err != nil {
		return false, fmt.Errorf("read the tickets of the findings' tasks: %w", err)
	}
	return any, nil
}

// AnyIssueAt reports whether a connection of the organization files the issue
// of a finding that waited for it when the finding reaches the status.
func (r *TicketingSyncSettingsRepository) AnyIssueAt(ctx context.Context, tenantID shared.ID, status string) (bool, error) {
	var on bool
	if err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM ticket_create_policies WHERE tenant_id = $1 AND create_from_status = $2)`, tenantID.String(), status).Scan(&on); err != nil {
		return false, fmt.Errorf("read ticket create policies: %w", err)
	}
	return on, nil
}

// SetFindingFollowsTicket stores the switch. When it goes from off to on, the
// reading state starts over from now in the same transaction (and a round
// still running for the time before loses its lease).
func (r *TicketingSyncSettingsRepository) SetFindingFollowsTicket(ctx context.Context, tenantID, integrationID shared.ID, on bool, by *shared.ID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var user sql.NullString
	if by != nil {
		user = sql.NullString{String: by.String(), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ticketing_sync_settings (tenant_id, integration_id) VALUES ($1, $2)
		ON CONFLICT DO NOTHING`, tenantID.String(), integrationID.String()); err != nil {
		return fmt.Errorf("save ticketing sync settings: %w", err)
	}
	var was bool
	if err := tx.QueryRowContext(ctx, `
		SELECT finding_follows_ticket FROM ticketing_sync_settings
		WHERE tenant_id = $1 AND integration_id = $2 FOR UPDATE`, tenantID.String(), integrationID.String()).Scan(&was); err != nil {
		return fmt.Errorf("save ticketing sync settings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE ticketing_sync_settings SET finding_follows_ticket = $3, updated_by = COALESCE($4, updated_by), updated_at = now()
		WHERE tenant_id = $1 AND integration_id = $2`, tenantID.String(), integrationID.String(), on, user); err != nil {
		return fmt.Errorf("save ticketing sync settings: %w", err)
	}
	if on && !was {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO jira_change_reads (tenant_id, integration_id) VALUES ($1, $2)
			ON CONFLICT (tenant_id, integration_id) DO UPDATE SET
				started_at = now(), read_from = '{}'::jsonb, next_run_at = now(),
				lease_token = NULL, lease_until = NULL, last_success_at = NULL, failures = 0,
				problem = '', problem_project = '', last_ignored_message_at = NULL`,
			tenantID.String(), integrationID.String()); err != nil {
			return fmt.Errorf("start reading changes: %w", err)
		}
		// Our moves from before belong to entries that are not read.
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM jira_own_moves WHERE tenant_id = $1 AND integration_id = $2`,
			tenantID.String(), integrationID.String()); err != nil {
			return fmt.Errorf("forget our earlier moves: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// SetOutbound stores what the change names, in one statement: two requests at
// once never lose each other's value. A new row starts from off.
func (r *TicketingSyncSettingsRepository) SetOutbound(ctx context.Context, tenantID, integrationID shared.ID, change ticketsync.OutboundChange, by *shared.ID) error {
	if change.Empty() {
		return nil
	}
	flag := func(b *bool) sql.NullBool {
		if b == nil {
			return sql.NullBool{}
		}
		return sql.NullBool{Bool: *b, Valid: true}
	}
	var user sql.NullString
	if by != nil {
		user = sql.NullString{String: by.String(), Valid: true}
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO ticketing_sync_settings AS s
			(tenant_id, integration_id, ticket_follows_finding, ticket_follows_unmapped, check_result_comments, updated_by)
		VALUES ($1, $2, COALESCE($3::boolean, false), COALESCE($4::boolean, $3::boolean, false), COALESCE($5::boolean, false), $6)
		ON CONFLICT (tenant_id, integration_id) DO UPDATE SET
			ticket_follows_finding = COALESCE($3::boolean, s.ticket_follows_finding),
			ticket_follows_unmapped = CASE
				WHEN $4::boolean IS NOT NULL THEN $4::boolean
				WHEN $3::boolean <> s.ticket_follows_finding THEN $3::boolean
				ELSE s.ticket_follows_unmapped END,
			check_result_comments = COALESCE($5::boolean, s.check_result_comments),
			updated_by = COALESCE($6::uuid, s.updated_by), updated_at = now()`,
		tenantID.String(), integrationID.String(), flag(change.TicketFollowsFinding), flag(change.TicketFollowsUnmapped),
		flag(change.CheckResultComments), user); err != nil {
		return fmt.Errorf("save ticketing sync settings: %w", err)
	}
	return nil
}

// WebhookSecretSaved turns the switch on and forgets the messages signed
// with the secret before: until a new one arrives, reading is the only way.
func (r *TicketingSyncSettingsRepository) WebhookSecretSaved(ctx context.Context, tenantID, integrationID shared.ID) error {
	if err := r.SetFindingFollowsTicket(ctx, tenantID, integrationID, true, nil); err != nil {
		return err
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE jira_change_reads SET last_message_at = NULL, next_run_at = now()
		WHERE tenant_id = $1 AND integration_id = $2`, tenantID.String(), integrationID.String()); err != nil {
		return fmt.Errorf("forget earlier messages: %w", err)
	}
	return nil
}
