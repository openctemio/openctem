package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ cirun.NewRepositoryStore = (*CIRunRepository)(nil)

// blockQuerier is a *sql.DB or a *sql.Tx.
type blockQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// NewRepositoryBlocked finds the block that refuses the sighting
// (cirun.NewRepositoryStore).
func (r *CIRunRepository) NewRepositoryBlocked(ctx context.Context, tenantID, configID shared.ID, sg cirun.Sighting, listed bool) (cirun.RepositoryBlock, error) {
	return repositoryBlock(ctx, r.db, tenantID.String(), configID.String(), sg, listed)
}

// repositoryBlock reads the first block that refuses the sighting: a project
// before a group, a block of this very path before one matched by an id.
// Learn mirrors what LearnBlocked would change.
func repositoryBlock(ctx context.Context, q blockQuerier, tenantID, configID string, sg cirun.Sighting, listed bool) (cirun.RepositoryBlock, error) {
	var b cirun.RepositoryBlock
	err := q.QueryRowContext(ctx, `
		SELECT kind, name, CASE kind
			WHEN 'project' THEN $5::text <> '' AND (project_id = ''
				OR (project_id = $5::text AND seen_as <> CASE WHEN name = $4::text THEN '' ELSE $4::text END))
			ELSE ($5::text <> '' AND NOT $5::text = ANY(known_project_ids) AND cardinality(known_project_ids) < $8::int)
				OR ($6::text <> '' AND NOT $6::text = ANY(known_namespace_ids) AND cardinality(known_namespace_ids) < $8::int
					AND $3::text IN (name, seen_as))
				OR ($6::text = ANY(known_namespace_ids) AND $7::text = $3::text
					AND seen_as <> CASE WHEN name = $3::text THEN '' ELSE $3::text END)
			END
		FROM ci_trust_new_repositories
		WHERE tenant_id = $1 AND config_id = $2 AND state = 'blocked'
			AND ((kind = 'project' AND (name = $4::text OR ($5::text <> '' AND project_id = $5::text)))
				OR (kind = 'group' AND ($3::text IN (name, seen_as)
					OR ($6::text <> '' AND $6::text = ANY(known_namespace_ids))
					OR ($5::text <> '' AND $5::text = ANY(known_project_ids) AND NOT $9::boolean))))
		ORDER BY kind DESC, (name IN ($3::text, $4::text)) DESC, name LIMIT 1`,
		tenantID, configID, sg.Group, sg.Project, sg.ProjectID, sg.NamespaceID, strings.ToLower(sg.NamespacePath),
		cirun.MaxKnownIDsPerBlock, listed).Scan(&b.Kind, &b.Name, &b.Learn)
	if errors.Is(err, sql.ErrNoRows) {
		return cirun.RepositoryBlock{}, nil
	}
	if err != nil {
		return cirun.RepositoryBlock{}, fmt.Errorf("check blocked ci repository: %w", err)
	}
	return b, nil
}

// LearnBlocked records what a refused sighting tells about its block. A
// project row keeps the first project id it gets: another project under the
// path is refused for the path and never replaces it. A namespace is the
// group's when it is under the group's name (a project moved elsewhere does
// not bring its new group with it), and the name the group has now is told
// by the group's own namespace only.
func (r *CIRunRepository) LearnBlocked(ctx context.Context, tenantID, configID shared.ID, b cirun.RepositoryBlock, sg cirun.Sighting) error {
	var err error
	if b.Kind == cirun.NewRepoProject {
		_, err = r.db.ExecContext(ctx, `UPDATE ci_trust_new_repositories
			SET project_id = $4::text,
				namespace_path = CASE WHEN project_id = '' THEN $6::text ELSE namespace_path END,
				namespace_id = CASE WHEN project_id = '' THEN $7::text ELSE namespace_id END,
				seen_as = CASE WHEN name = $5::text THEN '' ELSE $5::text END
			WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3 AND state = 'blocked'
				AND $4::text <> '' AND project_id IN ('', $4::text)`,
			tenantID.String(), configID.String(), b.Name, sg.ProjectID, sg.Project, sg.NamespacePath, sg.NamespaceID)
	} else {
		_, err = r.db.ExecContext(ctx, `UPDATE ci_trust_new_repositories
			SET known_project_ids = CASE WHEN $4::text <> '' AND NOT $4::text = ANY(known_project_ids) AND cardinality(known_project_ids) < $8::int
					THEN array_append(known_project_ids, $4::text) ELSE known_project_ids END,
				known_namespace_ids = CASE WHEN $5::text <> '' AND $6::text IN (name, seen_as) AND NOT $5::text = ANY(known_namespace_ids)
						AND cardinality(known_namespace_ids) < $8::int
					THEN array_append(known_namespace_ids, $5::text) ELSE known_namespace_ids END,
				seen_as = CASE WHEN $7::text <> $6::text OR NOT $5::text = ANY(known_namespace_ids) THEN seen_as
					WHEN name = $6::text THEN '' ELSE $6::text END
			WHERE tenant_id = $1 AND config_id = $2 AND kind = 'group' AND name = $3 AND state = 'blocked'`,
			tenantID.String(), configID.String(), b.Name, sg.ProjectID, sg.NamespaceID, sg.Group, strings.ToLower(sg.NamespacePath),
			cirun.MaxKnownIDsPerBlock)
	}
	if err != nil {
		return fmt.Errorf("record ids of a blocked ci repository: %w", err)
	}
	return nil
}

// ForgetBlockedIDs drops the ids and current paths of the configuration's
// blocks; the blocked paths stay.
func (r *CIRunRepository) ForgetBlockedIDs(ctx context.Context, tenantID, configID shared.ID) error {
	_, err := r.db.ExecContext(ctx, `UPDATE ci_trust_new_repositories
		SET project_id = '', namespace_path = '', namespace_id = '', known_project_ids = '{}', known_namespace_ids = '{}', seen_as = ''
		WHERE tenant_id = $1 AND config_id = $2 AND state = 'blocked'`, tenantID.String(), configID.String())
	if err != nil {
		return fmt.Errorf("forget ids of blocked ci repositories: %w", err)
	}
	return nil
}

// fillBlockIDs gives a block the ids the configuration knows: a project's
// from its runs and pipelines, when they all name one project; a group's
// from the projects last seen in it.
func fillBlockIDs(ctx context.Context, q blockQuerier, tenantID, configID string, it cirun.NewRepositoryItem) error {
	var err error
	if it.Kind == cirun.NewRepoProject {
		_, err = q.ExecContext(ctx, `
			WITH pipelines AS (
				SELECT p.id, p.external_repo_id, p.repository_name FROM ci_trust_configs c
				JOIN ci_pipelines p ON p.tenant_id = c.tenant_id AND p.trust_config_id = c.id AND p.provider = c.provider AND p.issuer = c.issuer
				WHERE c.tenant_id = $1 AND c.id = $2
			), seen AS (
				SELECT external_repo_id AS id FROM pipelines WHERE lower(repository_name) = $3
				UNION
				SELECT p.external_repo_id FROM pipelines p
				JOIN ci_runs r ON r.tenant_id = $1 AND r.pipeline_id = p.id WHERE lower(r.repository) = $3
			)
			UPDATE ci_trust_new_repositories SET project_id = (SELECT min(id) FROM seen)
			WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3 AND state = 'blocked' AND project_id = ''
				AND (SELECT count(*) FROM seen) = 1`, tenantID, configID, it.Name)
	} else {
		_, err = q.ExecContext(ctx, `
			WITH projects AS (
				SELECT DISTINCT ON (project_id) project_id AS id, group_name FROM ci_trust_new_repositories
				WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND project_id <> ''
				ORDER BY project_id, last_seen DESC, group_name
			), namespaces AS (
				SELECT DISTINCT ON (namespace_id) namespace_id AS id, group_name FROM ci_trust_new_repositories
				WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND namespace_id <> ''
				ORDER BY namespace_id, last_seen DESC, group_name
			)
			UPDATE ci_trust_new_repositories
			SET known_project_ids = ARRAY(SELECT unnest(known_project_ids) UNION SELECT id FROM projects WHERE group_name = $3 LIMIT $4),
				known_namespace_ids = ARRAY(SELECT unnest(known_namespace_ids) UNION SELECT id FROM namespaces WHERE group_name = $3 LIMIT $4)
			WHERE tenant_id = $1 AND config_id = $2 AND kind = 'group' AND name = $3 AND state = 'blocked'`,
			tenantID, configID, it.Name, cirun.MaxKnownIDsPerBlock)
	}
	if err != nil {
		return fmt.Errorf("fill ids of a blocked ci repository: %w", err)
	}
	return nil
}

// RecordPendingRepository records a sighting of a new project with the
// verified ids of its first sighting. firstOfGroup is true when the
// project's group had no row of the configuration before (a new group asks).
// At most cirun.MaxPendingPerGroup pending rows per group and
// cirun.MaxPendingRepositories per configuration: past either nothing is
// recorded and the outcome says which list is full. An approved row of a
// project the configuration no longer lists becomes pending again with the
// new sighting's ids.
func (r *CIRunRepository) RecordPendingRepository(ctx context.Context, tenantID, configID shared.ID, sg cirun.Sighting, at time.Time) (string, bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback() }()
	tid, cid := tenantID.String(), configID.String()
	// One writer per configuration at a time, so the bounds and the
	// first-of-group answer hold under concurrent exchanges.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('ci_new_repo:' || $1))`, cid); err != nil {
		return "", false, err
	}
	var groupSeen bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ci_trust_new_repositories
		WHERE tenant_id = $1 AND config_id = $2 AND group_name = $3)`, tid, cid, sg.Group).Scan(&groupSeen); err != nil {
		return "", false, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE ci_trust_new_repositories SET last_seen = GREATEST(last_seen, $5), count = count + 1
		WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3 AND group_name = $4 AND state <> 'approved'`,
		tid, cid, sg.Project, sg.Group, at.UTC())
	if err != nil {
		return "", false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var inGroup, total int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE group_name = $3), count(*)
			FROM ci_trust_new_repositories WHERE tenant_id = $1 AND config_id = $2 AND state = 'pending'`,
			tid, cid, sg.Group).Scan(&inGroup, &total); err != nil {
			return "", false, err
		}
		if inGroup >= cirun.MaxPendingPerGroup {
			return cirun.SightingGroupFull, false, nil
		}
		if total >= cirun.MaxPendingRepositories {
			return cirun.SightingListFull, false, nil
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ci_trust_new_repositories (tenant_id, config_id, kind, name, group_name, state, first_seen, last_seen, count,
				project_id, namespace_path, namespace_id)
			SELECT $1, $2, 'project', $3, $4, 'pending', $5, $5, 1, $6, $7, $8
			WHERE EXISTS (SELECT 1 FROM ci_trust_configs WHERE id = $2 AND tenant_id = $1)
			ON CONFLICT (config_id, kind, name) DO UPDATE
			SET state = 'pending', first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen, count = 1,
				project_id = EXCLUDED.project_id, namespace_path = EXCLUDED.namespace_path, namespace_id = EXCLUDED.namespace_id,
				decided_by = '', decided_at = NULL
			WHERE ci_trust_new_repositories.state = 'approved' AND ci_trust_new_repositories.tenant_id = EXCLUDED.tenant_id`,
			tid, cid, sg.Project, sg.Group, at.UTC(), sg.ProjectID, sg.NamespacePath, sg.NamespaceID); err != nil {
			return "", false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return cirun.SightingRecorded, !groupSeen, nil
}

// ApprovedProjectID returns the project id an approved project was seen with.
func (r *CIRunRepository) ApprovedProjectID(ctx context.Context, tenantID, configID shared.ID, project string) (string, bool, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `SELECT project_id FROM ci_trust_new_repositories
		WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3 AND state = 'approved'`,
		tenantID.String(), configID.String(), project).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read approved ci repository: %w", err)
	}
	return id, true, nil
}

// ListNewRepositories lists the configuration's pending, blocked and
// automatically accepted rows, by state, group then name.
func (r *CIRunRepository) ListNewRepositories(ctx context.Context, tenantID, configID shared.ID) ([]cirun.NewRepository, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT kind, name, group_name, state, first_seen, last_seen, count, decided_by, decided_at,
			project_id, namespace_path, namespace_id, seen_as
		FROM ci_trust_new_repositories WHERE tenant_id = $1 AND config_id = $2
			AND (state IN ('pending', 'blocked') OR (state = 'approved' AND decided_by = $4))
		ORDER BY state, group_name, kind DESC, name LIMIT $3`,
		tenantID.String(), configID.String(), cirun.MaxPendingRepositories*2+cirun.MaxAcceptedRepositories, cirun.DecidedAutomatic)
	if err != nil {
		return nil, fmt.Errorf("list ci new repositories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.NewRepository{}
	for rows.Next() {
		var n cirun.NewRepository
		if err := rows.Scan(&n.Kind, &n.Name, &n.Group, &n.State, &n.FirstSeen, &n.LastSeen, &n.Count, &n.DecidedBy, &n.DecidedAt,
			&n.ProjectID, &n.NamespacePath, &n.NamespaceID, &n.SeenAs); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ApplyNewRepositoryDecision records a decision in one transaction:
// approving removes the rows it covers (a group: its pending projects and
// its block), blocking upserts a blocked row with the ids known for it (a
// group: also removes its pending projects), unblocking removes the block and
// any other block of the same project id.
func (r *CIRunRepository) ApplyNewRepositoryDecision(ctx context.Context, tenantID, configID shared.ID, d cirun.NewRepositoryDecision, by string, at time.Time) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	tid, cid := tenantID.String(), configID.String()
	// The lock of RecordPendingRepository: a run recorded meanwhile is either
	// in the block's ids or refused by the block.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('ci_new_repo:' || $1))`, cid); err != nil {
		return err
	}
	if d.Action == cirun.DecisionBlock {
		if err := blockItems(ctx, tx, tid, cid, d.Items, by, at); err != nil {
			return err
		}
		return tx.Commit()
	}
	for _, it := range d.Items {
		if d.Action == cirun.DecisionApprove && it.Kind == cirun.NewRepoGroup {
			if _, err := tx.ExecContext(ctx, `DELETE FROM ci_trust_new_repositories
				WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND group_name = $3 AND state = 'pending'`, tid, cid, it.Name); err != nil {
				return err
			}
		}
		if d.Action == cirun.DecisionApprove && it.Kind == cirun.NewRepoProject {
			// Keep the pending row as approved: the first admitted run must
			// carry the project id that was seen and approved.
			if _, err := tx.ExecContext(ctx, `UPDATE ci_trust_new_repositories
				SET state = 'approved', decided_by = $4, decided_at = $5
				WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3 AND state = 'pending'`,
				tid, cid, it.Name, by, at.UTC()); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ci_trust_new_repositories
			WHERE tenant_id = $1 AND config_id = $2 AND kind = $3 AND state <> 'approved'
				AND (name = $4 OR (kind = 'project' AND state = 'blocked' AND project_id IN (
					SELECT b.project_id FROM ci_trust_new_repositories b WHERE b.tenant_id = $1 AND b.config_id = $2
						AND b.kind = 'project' AND b.name = $4 AND b.state = 'blocked' AND b.project_id <> '')))`,
			tid, cid, it.Kind, it.Name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// blockItems writes the blocked rows. A project the configuration saw keeps
// the ids it was seen with; blocking again keeps what the block knows.
func blockItems(ctx context.Context, tx *sql.Tx, tid, cid string, items []cirun.NewRepositoryItem, by string, at time.Time) error {
	for _, it := range items {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ci_trust_new_repositories (tenant_id, config_id, kind, name, group_name, state, first_seen, last_seen, count, decided_by, decided_at)
			SELECT $1, $2, $3, $4, $5, 'blocked', $6, $6, 0, $7, $6
			WHERE EXISTS (SELECT 1 FROM ci_trust_configs WHERE id = $2 AND tenant_id = $1)
			ON CONFLICT (config_id, kind, name) DO UPDATE
			SET state = 'blocked', decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at
			WHERE ci_trust_new_repositories.tenant_id = EXCLUDED.tenant_id`,
			tid, cid, it.Kind, it.Name, it.Group(), at.UTC(), by); err != nil {
			return err
		}
		if err := fillBlockIDs(ctx, tx, tid, cid, it); err != nil {
			return err
		}
		if it.Kind != cirun.NewRepoGroup {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ci_trust_new_repositories
			WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND group_name = $3 AND state = 'pending'`, tid, cid, it.Name); err != nil {
			return err
		}
	}
	return nil
}

// AcceptRepository records a project as accepted automatically, under the
// same per-configuration lock as RecordPendingRepository. A row the project
// already has (pending from an earlier sighting, or approved) keeps the ids
// it was first seen with, so the caller's binding check compares the token
// with them; a new row takes the sighting's ids, within
// cirun.MaxAcceptedPerGroup and cirun.MaxAcceptedRepositories. A pending row
// is accepted within the same bounds.
func (r *CIRunRepository) AcceptRepository(ctx context.Context, tenantID, configID shared.ID, sg cirun.Sighting, at time.Time) (cirun.Acceptance, error) {
	var out cirun.Acceptance
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()
	tid, cid := tenantID.String(), configID.String()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('ci_new_repo:' || $1))`, cid); err != nil {
		return out, err
	}
	// Blocked since the caller looked: nothing is accepted.
	if b, err := repositoryBlock(ctx, tx, tid, cid, sg, false); err != nil {
		return out, err
	} else if b.Blocked() {
		return cirun.Acceptance{Outcome: cirun.SightingBlocked}, nil
	}
	var groupSeen bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ci_trust_new_repositories
		WHERE tenant_id = $1 AND config_id = $2 AND group_name = $3)`, tid, cid, sg.Group).Scan(&groupSeen); err != nil {
		return out, err
	}
	var state, decidedBy, projectID string
	err = tx.QueryRowContext(ctx, `SELECT state, decided_by, project_id FROM ci_trust_new_repositories
		WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3 FOR UPDATE`,
		tid, cid, sg.Project).Scan(&state, &decidedBy, &projectID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		full, err := acceptedFull(ctx, tx, tid, cid, sg)
		if err != nil || full.Outcome != "" {
			return full, err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO ci_trust_new_repositories (tenant_id, config_id, kind, name, group_name, state, first_seen, last_seen, count,
				project_id, namespace_path, namespace_id, decided_by, decided_at)
			SELECT $1, $2, 'project', $3, $4, 'approved', $5, $5, 1, $6, $7, $8, $9, $5
			WHERE EXISTS (SELECT 1 FROM ci_trust_configs WHERE id = $2 AND tenant_id = $1)`,
			tid, cid, sg.Project, sg.Group, at.UTC(), sg.ProjectID, sg.NamespacePath, sg.NamespaceID, cirun.DecidedAutomatic)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return out, fmt.Errorf("accept ci repository: %w", shared.ErrNotFound)
		}
		out = cirun.Acceptance{Outcome: cirun.SightingAccepted, ProjectID: sg.ProjectID}
	case err != nil:
		return out, err
	case state == cirun.NewRepoBlocked:
		return cirun.Acceptance{Outcome: cirun.SightingBlocked}, nil
	case projectID != "" && projectID != sg.ProjectID:
		// Another project took the path over: the row stays as it is, bound
		// to the id it was first seen with.
		return cirun.Acceptance{Outcome: cirun.SightingIDMismatch, ProjectID: projectID}, nil
	default:
		// A pending row (seen while new projects were held, or past the
		// bounds) or a row an administrator approved: accepted now, bound to
		// the ids it has.
		if state == cirun.NewRepoPending {
			full, err := acceptedFull(ctx, tx, tid, cid, sg)
			if err != nil || full.Outcome != "" {
				return full, err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE ci_trust_new_repositories
			SET state = 'approved', last_seen = GREATEST(last_seen, $4), count = count + 1,
				decided_at = CASE WHEN state = 'approved' AND decided_by = $5 THEN decided_at ELSE $4 END,
				decided_by = $5,
				project_id = CASE WHEN project_id = '' THEN $6 ELSE project_id END,
				namespace_path = CASE WHEN project_id = '' THEN $7 ELSE namespace_path END,
				namespace_id = CASE WHEN project_id = '' THEN $8 ELSE namespace_id END
			WHERE tenant_id = $1 AND config_id = $2 AND kind = 'project' AND name = $3`,
			tid, cid, sg.Project, at.UTC(), cirun.DecidedAutomatic, sg.ProjectID, sg.NamespacePath, sg.NamespaceID); err != nil {
			return out, err
		}
		if projectID == "" {
			projectID = sg.ProjectID
		}
		out = cirun.Acceptance{Outcome: cirun.SightingAccepted, ProjectID: projectID}
		if state == cirun.NewRepoApproved && decidedBy == cirun.DecidedAutomatic {
			out.Outcome = cirun.SightingKnown
		}
	}
	out.FirstOfGroup = !groupSeen
	if err := tx.Commit(); err != nil {
		return cirun.Acceptance{}, err
	}
	return out, nil
}

// acceptedFull says whether the configuration accepted as many projects as it
// may ("" when there is room), and whether the project ran before.
func acceptedFull(ctx context.Context, tx *sql.Tx, tenantID, configID string, sg cirun.Sighting) (cirun.Acceptance, error) {
	var out cirun.Acceptance
	var inGroup, total int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE group_name = $3), count(*)
		FROM ci_trust_new_repositories WHERE tenant_id = $1 AND config_id = $2 AND state = 'approved' AND decided_by = $4`,
		tenantID, configID, sg.Group, cirun.DecidedAutomatic).Scan(&inGroup, &total); err != nil {
		return out, fmt.Errorf("count accepted ci repositories: %w", err)
	}
	switch {
	case inGroup >= cirun.MaxAcceptedPerGroup:
		out.Outcome = cirun.SightingGroupFull
	case total >= cirun.MaxAcceptedRepositories:
		out.Outcome = cirun.SightingListFull
	default:
		return out, nil
	}
	if sg.ProjectID == "" {
		return out, nil
	}
	// The provider and the issuer are the configuration's: with them the
	// lookup is one probe of uq_ci_pipelines_identity, on every token request
	// of a project past the bounds.
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ci_trust_configs c
		JOIN ci_pipelines p ON p.tenant_id = c.tenant_id AND p.provider = c.provider AND p.issuer = c.issuer
		WHERE c.tenant_id = $1 AND c.id = $2 AND p.trust_config_id = c.id AND p.external_repo_id = $3)`,
		tenantID, configID, sg.ProjectID).Scan(&out.RanBefore); err != nil {
		return cirun.Acceptance{}, fmt.Errorf("check pipelines of ci repository: %w", err)
	}
	return out, nil
}

// acceptedFilter is the SQL of a project accepted automatically that no
// block refuses, by its group or by the ids it was accepted with ($1 tenant,
// $2 configuration, $3 cirun.DecidedAutomatic).
const acceptedFilter = `a.tenant_id = $1 AND a.config_id = $2 AND a.kind = 'project' AND a.state = 'approved' AND a.decided_by = $3
	AND NOT EXISTS (SELECT 1 FROM ci_trust_new_repositories b WHERE b.tenant_id = $1 AND b.config_id = $2 AND b.state = 'blocked'
		AND ((b.kind = 'project' AND b.project_id <> '' AND b.project_id = a.project_id)
			OR (b.kind = 'group' AND (a.group_name IN (b.name, b.seen_as) OR (a.namespace_id <> '' AND a.namespace_id = ANY(b.known_namespace_ids))
				OR (a.project_id <> '' AND a.project_id = ANY(b.known_project_ids))))))`

// AcceptedRepositories lists the projects accepted automatically whose group
// is not blocked, by name.
func (r *CIRunRepository) AcceptedRepositories(ctx context.Context, tenantID, configID shared.ID) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT a.name FROM ci_trust_new_repositories a WHERE `+acceptedFilter+`
		ORDER BY a.name LIMIT $4`, tenantID.String(), configID.String(), cirun.DecidedAutomatic, cirun.MaxAcceptedRepositories)
	if err != nil {
		return nil, fmt.Errorf("list accepted ci repositories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// RepositoryAccepted reports whether the project is accepted automatically
// and its group is not blocked.
func (r *CIRunRepository) RepositoryAccepted(ctx context.Context, tenantID, configID shared.ID, project string) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ci_trust_new_repositories a WHERE `+acceptedFilter+` AND a.name = $4)`,
		tenantID.String(), configID.String(), cirun.DecidedAutomatic, project).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check accepted ci repository: %w", err)
	}
	return ok, nil
}
