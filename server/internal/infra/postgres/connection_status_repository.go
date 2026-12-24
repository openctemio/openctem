package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ConnectionStatusRepository reads what is stored about the Jira connections
// of an organization, for the page that says whether they work
// (docs/specs/ticketing-connection-page.md).
type ConnectionStatusRepository struct{ db *DB }

// NewConnectionStatusRepository creates the repository.
func NewConnectionStatusRepository(db *DB) *ConnectionStatusRepository {
	return &ConnectionStatusRepository{db: db}
}

// ListFacts reads every Jira connection of the tenant, or only id, in one
// query. The newest created ticket comes from
// idx_ticket_links_connection_created, one row per connection.
func (r *ConnectionStatusRepository) ListFacts(ctx context.Context, tenantID shared.ID, id *shared.ID) ([]appjira.ConnectionFacts, error) {
	var only sql.NullString
	if id != nil {
		only = sql.NullString{String: id.String(), Valid: true}
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT i.id, i.name, COALESCE(i.status, 'pending'), COALESCE(i.status_code, ''), COALESCE(i.status_message, ''), i.last_sync_at,
		       COALESCE(i.config, '{}'::jsonb),
		       COALESCE(i.metadata -> 'ticketing_health', '{}'::jsonb),
		       COALESCE(s.finding_follows_ticket, false), COALESCE(s.ticket_follows_finding, false),
		       COALESCE(s.ticket_follows_unmapped, false), COALESCE(s.check_result_comments, false),
		       `+jiraHasLinks+`, `+jiraWebhookWorks+`,
		       r.started_at, r.last_success_at, r.last_message_at, r.last_ignored_message_at,
		       COALESCE(r.failures, 0), COALESCE(r.problem, ''), COALESCE(r.problem_project, ''),
		       t.external_key, t.url, t.created_at, h.waiting, h.since
		FROM integrations i
		LEFT JOIN ticketing_sync_settings s ON s.tenant_id = i.tenant_id AND s.integration_id = i.id
		LEFT JOIN jira_change_reads r ON r.tenant_id = i.tenant_id AND r.integration_id = i.id
		LEFT JOIN LATERAL (
			SELECT l.external_key, l.url, l.created_at FROM ticket_links l
			WHERE l.tenant_id = i.tenant_id AND l.integration_id = i.id AND l.source = 'platform'
			ORDER BY l.created_at DESC LIMIT 1
		) t ON true
		LEFT JOIN LATERAL (
			SELECT count(*) AS waiting, max(c.checked_at) AS since FROM ticket_create_holds c
			WHERE c.tenant_id = i.tenant_id AND c.integration_id = i.id AND c.reason = 'create_failed'
		) h ON true
		WHERE i.tenant_id = $2 AND i.provider = 'jira' AND ($3::uuid IS NULL OR i.id = $3::uuid)
		ORDER BY i.name, i.id`, pgSeconds(appjira.WebhookSilence), tenantID.String(), only)
	if err != nil {
		return nil, fmt.Errorf("read connection facts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []appjira.ConnectionFacts
	for rows.Next() {
		var (
			f                                  appjira.ConnectionFacts
			rid                                string
			config, health                     []byte
			tested, started, success           sql.NullTime
			message, ignored, created, waiting sql.NullTime
			key, url                           sql.NullString
		)
		if err := rows.Scan(&rid, &f.Name, &f.Status, &f.StatusCode, &f.StatusMessage, &tested, &config, &health,
			&f.Switches.FindingFollowsTicket, &f.Switches.TicketFollowsFinding, &f.Switches.TicketFollowsUnmapped, &f.Switches.CheckResultComments,
			&f.Reads.HasLinks, &f.Reads.WebhookWorks, &started, &success, &message, &ignored,
			&f.Reads.Failures, &f.Reads.Problem, &f.Reads.ProblemProject,
			&key, &url, &created, &f.Waiting, &waiting); err != nil {
			return nil, fmt.Errorf("scan connection facts: %w", err)
		}
		if f.IntegrationID, err = shared.IDFromString(rid); err != nil {
			return nil, fmt.Errorf("scan connection facts: %w", err)
		}
		f.TestedAt, f.WaitingSince = timeOrNil(tested), timeOrNil(waiting)
		f.Reads.FollowsTicket, f.Reads.Disabled, f.Reads.StartedAt = f.Switches.FindingFollowsTicket, f.Status == "disabled", started.Time
		f.Reads.LastSuccessAt, f.Reads.LastMessageAt, f.Reads.LastIgnoredMessageAt = timeOrNil(success), timeOrNil(message), timeOrNil(ignored)
		if created.Valid {
			f.LastTicket = &appjira.LastTicket{Key: key.String, URL: url.String, CreatedAt: created.Time.UTC()}
		}
		f.Refusals = refusalsOf(health)
		var c map[string]any
		if err := json.Unmarshal(config, &c); err != nil {
			return nil, fmt.Errorf("decode connection config: %w", err)
		}
		f.Mapping = appjira.ParseMappingConfig(c)
		f.HasDefaultProject = f.Mapping.DefaultProjectKey != ""
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read connection facts: %w", err)
	}
	return out, nil
}

// refusalsOf reads metadata.ticketing_health; an entry of another shape is
// skipped, so one odd row never hides the page.
func refusalsOf(raw []byte) []appjira.TicketRefusal {
	var byKind map[string]json.RawMessage
	if json.Unmarshal(raw, &byKind) != nil {
		return nil
	}
	var out []appjira.TicketRefusal
	for kind, v := range byKind {
		var e struct {
			IssueType string    `json:"issue_type"`
			Fields    []string  `json:"fields"`
			At        time.Time `json:"at"`
		}
		if json.Unmarshal(v, &e) == nil && !e.At.IsZero() {
			out = append(out, appjira.TicketRefusal{Kind: kind, IssueType: e.IssueType, Fields: e.Fields, At: e.At.UTC()})
		}
	}
	slices.SortFunc(out, func(a, b appjira.TicketRefusal) int { return strings.Compare(a.Kind, b.Kind) })
	return out
}

// ListMappings reads the field mappings of one connection with the data level
// of the published version.
func (r *ConnectionStatusRepository) ListMappings(ctx context.Context, tenantID, id shared.ID) ([]appjira.ConnectionMapping, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.id, p.object_kind, p.project_key, p.issue_type, p.published_version, p.dry_run, COALESCE(v.spec ->> 'minimization', '')
		FROM ticket_mapping_profiles p
		LEFT JOIN ticket_mapping_versions v ON v.profile_id = p.id AND v.tenant_id = p.tenant_id AND v.version = p.published_version
		WHERE p.tenant_id = $1 AND p.integration_id = $2
		ORDER BY p.project_key, p.object_kind, p.issue_type`, tenantID.String(), id.String())
	if err != nil {
		return nil, fmt.Errorf("read connection mappings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []appjira.ConnectionMapping
	for rows.Next() {
		var m appjira.ConnectionMapping
		if err := rows.Scan(&m.MappingID, &m.Kind, &m.ProjectKey, &m.IssueType, &m.Version, &m.LogOnly, &m.Level); err != nil {
			return nil, fmt.Errorf("scan connection mapping: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read connection mappings: %w", err)
	}
	return out, nil
}
