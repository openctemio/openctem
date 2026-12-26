package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// NetworkPath compares the way the retest's jobs reached their target with the
// way of the scan that last saw the finding, by the rules of pathJudge. A
// version re-check has no jobs of its own: the jobs of its run count.
func (r *FindingRetestRepository) NetworkPath(ctx context.Context, rt *retest.Retest) (retest.PathMatch, error) {
	var (
		last = coverageCandidate{id: rt.FindingID}
		seen string
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(f.file_path, ''), COALESCE(f.network_port, 0), COALESCE(a.name, ''), COALESCE((
			SELECT `+jobPathSQL("jc")+`
			FROM ingest_reports jr JOIN commands jc ON jc.tenant_id = jr.tenant_id AND jc.id = jr.command_id
			WHERE jr.tenant_id = f.tenant_id AND jr.report_id::text = f.scan_id
			ORDER BY jr.received_at DESC LIMIT 1), '')
		FROM findings f
		LEFT JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
		WHERE f.tenant_id = $1 AND f.id = $2`, rt.TenantID.String(), rt.FindingID.String()).
		Scan(&last.place.Location, &last.place.Port, &last.place.Asset, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return retest.PathUnknown, nil // the finding is gone: nothing moves
	}
	if err != nil {
		return retest.PathUnknown, fmt.Errorf("network path of the last sighting: %w", err)
	}
	findings := NewFindingRepository(r.db)
	judge, err := findings.newPathJudge(ctx, rt.TenantID, shared.ID{})
	if err != nil {
		return retest.PathUnknown, err
	}
	paths, err := r.jobPaths(ctx, rt)
	if err != nil {
		return retest.PathUnknown, err
	}
	match := judge.retestMatch(seen, paths)
	if match == retest.PathSame {
		return match, nil
	}
	where, err := findings.hostScopes(ctx, rt.TenantID, []coverageCandidate{last})
	if err != nil {
		return retest.PathUnknown, err
	}
	if where[last.id] == hostPublic {
		return retest.PathSame, nil // the same machine on every path
	}
	return match, nil
}

// retestMatch compares the path of every job of a retest with the path of the
// earlier scan, for an internal target.
func (j *pathJudge) retestMatch(seen string, jobs []string) retest.PathMatch {
	was, _ := j.route(seen)
	if len(jobs) == 0 {
		jobs = []string{""}
	}
	out := retest.PathSame
	for _, job := range jobs {
		is, _ := j.route(job)
		switch {
		case was == "" || is == "":
			if out == retest.PathSame {
				out = retest.PathUnknown
			}
		case was != is:
			out = retest.PathDifferent
		}
	}
	return out
}

// jobPaths lists the recorded paths of the retest's jobs, "" for one without.
func (r *FindingRetestRepository) jobPaths(ctx context.Context, rt *retest.Retest) ([]string, error) {
	var ids []string
	for _, id := range []*shared.ID{rt.CheckCommandID, rt.ReachCommandID} {
		if id != nil {
			ids = append(ids, id.String())
		}
	}
	where, arg := `c.id = ANY($2::uuid[])`, any(pq.Array(ids))
	if len(ids) == 0 {
		if rt.RunID == nil {
			return nil, nil
		}
		where, arg = `c.payload->>'scan_run_id' = $2 AND c.status = 'completed'`, rt.RunID.String()
	}
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT COALESCE(`+jobPathSQL("c")+`, '') FROM commands c WHERE c.tenant_id = $1 AND `+where,
		rt.TenantID.String(), arg)
	if err != nil {
		return nil, fmt.Errorf("network paths of the retest: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("scan a network path of the retest: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
