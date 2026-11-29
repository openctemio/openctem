package postgres

// Verdict revisions of CI runs and re-judging after a decision
// (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, "Verdict
// revisions"). Every statement is tenant-scoped.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func truncateJobID(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

func revisionIDStrings(ids []shared.ID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !id.IsZero() {
			out = append(out, id.String())
		}
	}
	return out
}

// insertRevisionTx appends one verdict revision.
func insertRevisionTx(ctx context.Context, tx *sql.Tx, v cirun.VerdictRevision) error {
	at := v.CreatedAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	detail := []byte(v.Detail)
	if len(detail) == 0 {
		detail = []byte("{}")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO ci_run_verdicts (tenant_id, run_id, revision, verdict, detail, cause,
			decision_ids, actor_ids, reopened, serious, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7::uuid[], $8::uuid[], $9, $10, $11)`,
		v.TenantID.String(), v.RunID.String(), v.Revision, v.Verdict, detail, v.Cause,
		pq.Array(revisionIDStrings(v.DecisionIDs)), pq.Array(revisionIDStrings(v.ActorIDs)), v.Reopened, v.Serious, at)
	return err
}

// RunSnapshot returns the run's judge snapshot (nil: none).
func (r *CIRunRepository) RunSnapshot(ctx context.Context, tenantID, runID shared.ID) ([]byte, error) {
	var raw []byte
	err := r.db.QueryRowContext(ctx, `SELECT policy_snapshot FROM ci_runs WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), runID.String()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, cirun.ErrRunNotFound
	}
	return raw, err
}

// RejudgeCommits (see cirun.RevisionRepository). The head of a pull request
// is the commit of its latest run created in the window, whatever its
// status: after a new push the older commit is no head, so it is never
// re-judged and a new push never inherits a pass. Every query carries the
// tenant; the window and the tenant bound the scan (idx_ci_runs_tenant_created).
func (r *CIRunRepository) RejudgeCommits(ctx context.Context, tenantID shared.ID, f cirun.RejudgeFilter) ([]cirun.CommitKey, error) {
	limit := f.Limit
	if limit <= 0 || limit > cirun.MaxRejudgeCommits {
		limit = cirun.MaxRejudgeCommits
	}
	if f.FindingID == nil && f.AssetID == nil && !f.AnyRepository && f.RunID == nil {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `WITH heads AS (
			SELECT DISTINCT ON (c.repository_asset_id, c.pull_request)
			       c.repository_asset_id, c.pull_request, lower(c.commit_sha) AS sha
			FROM ci_runs c
			WHERE c.tenant_id = $1 AND c.pull_request <> '' AND c.created_at > $2
			  AND c.provider IN ('github', 'gitlab')
			  AND ($3::uuid IS NULL OR c.repository_asset_id = $3)
			  AND ($4::uuid IS NULL OR c.repository_asset_id =
			       (SELECT fa.asset_id FROM findings fa WHERE fa.tenant_id = $1 AND fa.id = $4))
			  AND ($5::uuid IS NULL OR (c.repository_asset_id, c.pull_request) =
			       (SELECT s.repository_asset_id, s.pull_request FROM ci_runs s WHERE s.tenant_id = $1 AND s.id = $5))
			ORDER BY c.repository_asset_id, c.pull_request, c.created_at DESC, c.id DESC
		)
		SELECT h.repository_asset_id, h.pull_request, h.sha FROM heads h
		WHERE ($5::uuid IS NULL OR h.sha = (SELECT lower(s.commit_sha) FROM ci_runs s WHERE s.tenant_id = $1 AND s.id = $5))
		  AND EXISTS (SELECT 1 FROM ci_runs x
		      WHERE x.tenant_id = $1 AND x.repository_asset_id = h.repository_asset_id AND lower(x.commit_sha) = h.sha
		        AND x.status = 'evaluated' AND x.verdict = 'fail' AND NOT x.fork AND x.commit_verified
		        AND x.policy_snapshot IS NOT NULL AND COALESCE(x.verdict_revised_at, x.evaluated_at) > $2
		        AND ($4::uuid IS NULL OR EXISTS (SELECT 1 FROM ci_run_findings rf
		            JOIN findings f ON f.tenant_id = rf.tenant_id AND f.fingerprint = rf.fingerprint
		            WHERE rf.tenant_id = x.tenant_id AND rf.run_id = x.id AND f.id = $4
		              AND f.asset_id = x.repository_asset_id)))
		ORDER BY h.repository_asset_id, h.pull_request
		LIMIT $6`,
		tenantID.String(), f.Since, nullID(f.AssetID), nullID(f.FindingID), nullID(f.RunID), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.CommitKey{}
	for rows.Next() {
		var asset string
		var k cirun.CommitKey
		if err := rows.Scan(&asset, &k.PullRequest, &k.CommitSHA); err != nil {
			return nil, err
		}
		k.RepositoryAssetID, _ = shared.IDFromString(asset)
		out = append(out, k)
	}
	return out, rows.Err()
}

// forUpdate locks the rows a read returns.
const forUpdate = ` FOR UPDATE`

// commitRunsSQL reads every run on one commit of a repository with a
// verdict, or being judged (idx_ci_runs_tenant_asset).
const commitRunsSQL = `SELECT ` + ciRunColumns + ` FROM ci_runs
	WHERE tenant_id = $1 AND repository_asset_id = $2 AND lower(commit_sha) = $3
	  AND (verdict IS NOT NULL OR status = 'running')
	ORDER BY id`

type ciQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func commitRuns(ctx context.Context, q ciQueryer, tenantID shared.ID, key cirun.CommitKey, lock bool) ([]cirun.Run, error) {
	query := commitRunsSQL
	if lock {
		query += forUpdate
	}
	rows, err := q.QueryContext(ctx, query, tenantID.String(), key.RepositoryAssetID.String(), strings.ToLower(key.CommitSHA))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var all []cirun.Run
	for rows.Next() {
		run, err := scanCIRun(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, run)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The latest verdict of each pipeline, and every run being judged (a
	// new scan on the commit not judged yet): the caller sees it running and
	// waits for it, so the commit never goes green while a scan is in flight.
	out := cirun.LatestPerPipeline(all)
	seen := make(map[shared.ID]bool, len(out))
	for _, r := range out {
		seen[r.ID] = true
	}
	for _, r := range all {
		if r.Status == cirun.StatusRunning && !seen[r.ID] {
			out = append(out, r)
		}
	}
	return out, nil
}

// CommitRuns (see cirun.RevisionRepository).
func (r *CIRunRepository) CommitRuns(ctx context.Context, tenantID shared.ID, key cirun.CommitKey) ([]cirun.Run, error) {
	return commitRuns(ctx, r.db, tenantID, key, false)
}

// appendRevisionSQL makes a re-judged revision the run's current verdict and
// queues its decoration.
const appendRevisionSQL = `UPDATE ci_runs SET verdict = $3, verdict_detail = $4, verdict_revision = $5,
		verdict_revised_at = $6, updated_at = NOW(),` + decorationQueued + `
	WHERE tenant_id = $1 AND id = $2 AND status = 'evaluated'`

// AppendCommitRevisions (see cirun.RevisionRepository). Every run on the
// commit is locked (in id order, so two re-judges of one commit never
// deadlock) for the whole re-judge: two decisions racing on a commit are
// judged one after the other and the second sees both; revision numbers
// follow the order of the commits. A reopen the circuit breaker holds
// appends nothing: the verdicts stay as they are, so a gate job asking
// again still gets the failing one.
func (r *CIRunRepository) AppendCommitRevisions(ctx context.Context, tenantID shared.ID, key cirun.CommitKey, a cirun.CommitRejudge) (cirun.CommitOutcome, error) {
	var out cirun.CommitOutcome
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		out = cirun.CommitOutcome{}
		latest, err := commitRuns(ctx, tx, tenantID, key, true)
		if err != nil || len(latest) == 0 {
			return err
		}
		byID := make(map[shared.ID]*cirun.Run, len(latest))
		for i := range latest {
			if latest[i].Status != cirun.StatusEvaluated || latest[i].TenantID != tenantID {
				out.Busy = true
				return nil
			}
			byID[latest[i].ID] = &latest[i]
		}
		built, err := a.Build(latest)
		if err != nil || built == nil || len(built.Revisions) == 0 {
			return err
		}
		revised := make(map[shared.ID]string, len(built.Revisions))
		for _, rev := range built.Revisions {
			if byID[rev.RunID] == nil {
				return fmt.Errorf("%w: a revision for a run that is not on the commit", shared.ErrValidation)
			}
			revised[rev.RunID] = rev.Verdict
		}
		reopen := cirun.CommitFails(latest, nil) && !cirun.CommitFails(latest, revised)
		serious := reopen && built.Serious
		if reopen {
			held, pausedNow, err := reopenGateTx(ctx, tx, tenantID, key, built.Revisions[0].RunID, a, serious)
			if err != nil {
				return err
			}
			if held {
				out.Held, out.PausedNow, out.Serious = true, pausedNow, serious
				return nil
			}
		}
		revs, err := appendRevisionsTx(ctx, tx, tenantID, byID, built.Revisions, reopen, serious)
		if err != nil {
			return err
		}
		out.Revisions, out.Reopened, out.Serious = revs, reopen, serious
		return nil
	})
	if err != nil {
		return cirun.CommitOutcome{}, err
	}
	return out, nil
}

// reopenGateTx decides whether a reopen of the commit goes ahead or is held
// (never dropped):
//   - the commit has a hold (of a paused person): held, whoever asks, so a
//     re-run of the check or another decision cannot open what waits for
//     an owner;
//   - the actor is paused: held, and recorded as the actor's hold;
//   - a serious reopen past the actor's hourly limit: the actor is paused
//     now (pausedNow) and the reopen held.
//
// One person's reopens are serialized by an advisory lock on tenant and
// person. Released (an owner released the actor's holds) skips the actor's
// own pause and count, not another person's hold.
func reopenGateTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, key cirun.CommitKey, runID shared.ID,
	a cirun.CommitRejudge, serious bool) (held, pausedNow bool, err error) {
	if a.ActorID != nil {
		if err := lockReopenActorTx(ctx, tx, tenantID, *a.ActorID); err != nil {
			return false, false, err
		}
	}
	// Only the hold of a person still paused blocks: a hold left after its
	// person was resumed (orphan) blocks nothing and is listed to owners.
	var holds bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ci_reopen_holds h
		JOIN ci_reopen_pauses p ON p.tenant_id = h.tenant_id AND p.user_id = h.user_id AND p.resumed_at IS NULL
		WHERE h.tenant_id = $1 AND h.repository_asset_id = $2 AND h.commit_sha = $3)`,
		tenantID.String(), key.RepositoryAssetID.String(), strings.ToLower(key.CommitSHA)).Scan(&holds); err != nil {
		return false, false, err
	}
	if holds {
		return true, false, nil
	}
	if a.ActorID == nil || a.Released {
		return false, false, nil
	}
	actor := a.ActorID.String()
	hold := func() error {
		_, err := tx.ExecContext(ctx, `INSERT INTO ci_reopen_holds (tenant_id, user_id, repository_asset_id, pull_request, commit_sha, run_id)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
			tenantID.String(), actor, key.RepositoryAssetID.String(), key.PullRequest, strings.ToLower(key.CommitSHA), runID.String())
		return err
	}
	var paused bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ci_reopen_pauses
		WHERE tenant_id = $1 AND user_id = $2 AND resumed_at IS NULL)`, tenantID.String(), actor).Scan(&paused); err != nil {
		return false, false, err
	}
	if paused {
		return true, false, hold()
	}
	if !serious || a.ReopenLimit <= 0 {
		return false, false, nil
	}
	// Serious reopens are counted per pull request, so one bulk decision
	// that reopens a pull request through several runs counts once. The
	// count restarts when an owner resumes the person.
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT (c.repository_asset_id, c.pull_request))
		FROM ci_run_verdicts v JOIN ci_runs c ON c.tenant_id = v.tenant_id AND c.id = v.run_id
		WHERE v.tenant_id = $1 AND v.reopened AND v.serious AND v.actor_ids @> ARRAY[$2::uuid]
		  AND v.created_at > GREATEST(NOW() - INTERVAL '1 hour', COALESCE(
		      (SELECT p.resumed_at FROM ci_reopen_pauses p WHERE p.tenant_id = $1 AND p.user_id = $2), '-infinity'))`,
		tenantID.String(), actor).Scan(&n); err != nil {
		return false, false, err
	}
	if n < a.ReopenLimit {
		return false, false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ci_reopen_pauses (tenant_id, user_id, reopens) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET paused_at = NOW(), reopens = EXCLUDED.reopens,
			resumed_at = NULL, resumed_by = NULL`, tenantID.String(), actor, n); err != nil {
		return false, false, err
	}
	return true, true, hold()
}

// ListVerdictRevisions (see cirun.RevisionRepository).
func (r *CIRunRepository) ListVerdictRevisions(ctx context.Context, tenantID, runID shared.ID) ([]cirun.VerdictRevision, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT revision, verdict, detail, cause, decision_ids::text[], actor_ids::text[],
			reopened, serious, created_at
		FROM ci_run_verdicts WHERE tenant_id = $1 AND run_id = $2 ORDER BY revision`, tenantID.String(), runID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.VerdictRevision{}
	for rows.Next() {
		v := cirun.VerdictRevision{TenantID: tenantID, RunID: runID}
		var decisions, actors []string
		var detail []byte
		if err := rows.Scan(&v.Revision, &v.Verdict, &detail, &v.Cause, pq.Array(&decisions), pq.Array(&actors),
			&v.Reopened, &v.Serious, &v.CreatedAt); err != nil {
			return nil, err
		}
		v.Detail = detail
		v.DecisionIDs = parseIDs(decisions)
		v.ActorIDs = parseIDs(actors)
		out = append(out, v)
	}
	return out, rows.Err()
}

func parseIDs(ss []string) []shared.ID {
	out := make([]shared.ID, 0, len(ss))
	for _, s := range ss {
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// MarkGateJobRetried (see cirun.RevisionRepository).
func (r *CIRunRepository) MarkGateJobRetried(ctx context.Context, tenantID, runID shared.ID, revision int) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE ci_runs SET gate_job_retried_revision = $3
		WHERE tenant_id = $1 AND id = $2 AND gate_job_retried_revision < $3`, tenantID.String(), runID.String(), revision)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReopenOnDecision reads the tenant's switch.
func (r *CIRunRepository) ReopenOnDecision(ctx context.Context, tenantID shared.ID) (bool, error) {
	var on bool
	err := r.db.QueryRowContext(ctx, `SELECT ci_reopen_on_decision FROM tenants WHERE id = $1`, tenantID.String()).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, shared.ErrNotFound
	}
	return on, err
}

// SetReopenOnDecision writes the tenant's switch.
func (r *CIRunRepository) SetReopenOnDecision(ctx context.Context, tenantID shared.ID, on bool) error {
	res, err := r.db.ExecContext(ctx, `UPDATE tenants SET ci_reopen_on_decision = $2 WHERE id = $1`, tenantID.String(), on)
	if err != nil {
		return err
	}
	return requireOneRow(res, shared.ErrNotFound)
}

// ReopenPauses lists the tenant's paused people, oldest pause first, with
// the merge requests each one's held reopens wait on, and the people an
// owner resumed whose holds were left (orphan holds, Paused false).
func (r *CIRunRepository) ReopenPauses(ctx context.Context, tenantID shared.ID) ([]cirun.ReopenPause, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT p.user_id, p.paused_at, p.reopens, p.resumed_at IS NULL,
			(SELECT count(*) FROM ci_reopen_holds h WHERE h.tenant_id = p.tenant_id AND h.user_id = p.user_id)
		FROM ci_reopen_pauses p
		WHERE p.tenant_id = $1 AND (p.resumed_at IS NULL OR EXISTS (SELECT 1 FROM ci_reopen_holds h
		      WHERE h.tenant_id = p.tenant_id AND h.user_id = p.user_id))
		ORDER BY p.paused_at LIMIT 200`, tenantID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.ReopenPause{}
	for rows.Next() {
		var p cirun.ReopenPause
		var uid string
		if err := rows.Scan(&uid, &p.PausedAt, &p.Reopens, &p.Paused, &p.Held); err != nil {
			return nil, err
		}
		p.UserID, _ = shared.IDFromString(uid)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ResumeReopen (see cirun.RevisionRepository). It takes the person's
// advisory lock, the one a reopen takes before it reads the pause and holds
// a reopen: a reopen racing the resume either holds before it (the hold is
// released here) or runs after it (the person is no longer paused), so no
// hold is left behind. The pause ends, the holds are removed and one
// re-judge job per held commit is queued, all in one transaction: a hold is
// released or kept, never lost.
func (r *CIRunRepository) ResumeReopen(ctx context.Context, tenantID, userID, ownerID shared.ID, release func(runID shared.ID) durablejob.Job) (bool, int, error) {
	resumed, released := false, 0
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := lockReopenActorTx(ctx, tx, tenantID, userID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE ci_reopen_pauses SET resumed_at = NOW(), resumed_by = $3
			WHERE tenant_id = $1 AND user_id = $2 AND resumed_at IS NULL`, tenantID.String(), userID.String(), ownerID.String())
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		runs, err := releaseHoldsTx(ctx, tx, tenantID, userID)
		if err != nil {
			return err
		}
		resumed, released = n > 0 || len(runs) > 0, len(runs)
		jobs := make([]durablejob.Job, 0, len(runs))
		for _, id := range runs {
			j := release(id)
			if j.TenantID != tenantID {
				return fmt.Errorf("%w: a release job of another tenant", shared.ErrValidation)
			}
			jobs = append(jobs, j)
		}
		return insertDurableJobsTx(ctx, tx, jobs)
	})
	if err != nil {
		return false, 0, err
	}
	return resumed, released, nil
}

// lockReopenActorTx serializes one person's reopens and resumes (advisory
// lock on tenant and person, held to the end of the transaction).
func lockReopenActorTx(ctx context.Context, tx *sql.Tx, tenantID, userID shared.ID) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ci_reopen:' || $1 || ':' || $2, 0))`,
		tenantID.String(), userID.String())
	return err
}

// ReopenForAttempt (see cirun.RevisionRepository). Only a token of this run
// issued after its verdict (a job of a later attempt joined it) opens it:
// a token of the judged attempt, still valid, cannot turn a verdict back
// into a running run. The verdict's failures are carried as when a later
// attempt opened the run.
func (r *CIRunRepository) ReopenForAttempt(ctx context.Context, tenantID, runID shared.ID, tokenHash []byte) (bool, error) {
	if len(tokenHash) == 0 {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `UPDATE ci_runs c SET status = 'running',
			carried_scan_failures = GREATEST(c.carried_scan_failures, COALESCE(c.scan_failures, 0)),
			carried_failed_capabilities = ARRAY(SELECT DISTINCT x FROM unnest(c.carried_failed_capabilities || c.failed_capabilities) AS x),
			updated_at = NOW()
		WHERE c.tenant_id = $1 AND c.id = $2 AND c.aggregate AND c.evidence_union AND c.status = 'evaluated'
		  AND EXISTS (SELECT 1 FROM ci_run_tokens t WHERE t.token_hash = $3 AND t.tenant_id = c.tenant_id
		      AND t.run_id = c.id AND t.expires_at > NOW() AND t.created_at > c.evaluated_at)`,
		tenantID.String(), runID.String(), tokenHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// LatestPullRequestRun (see cirun.RevisionRepository), within the re-judge
// window.
func (r *CIRunRepository) LatestPullRequestRun(ctx context.Context, tenantID shared.ID, repository, pullRequest string) (*cirun.Run, error) {
	run, err := scanCIRun(r.db.QueryRowContext(ctx, `SELECT `+ciRunColumns+` FROM ci_runs
		WHERE tenant_id = $1 AND repository = $2 AND pull_request = $3 AND verdict IS NOT NULL
		  AND created_at > NOW() - make_interval(secs => $4)
		ORDER BY created_at DESC, id DESC LIMIT 1`,
		tenantID.String(), repository, pullRequest, cirun.RejudgeWindow.Seconds()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, cirun.ErrRunNotFound
	}
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// appendRevisionsTx stores the revisions of a commit re-judge: each as its
// run's next revision (a run judged before revisions existed gets its stored
// verdict as revision 1 first) and as the run's current verdict, queuing its
// decoration.
func appendRevisionsTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, byID map[shared.ID]*cirun.Run,
	revisions []cirun.VerdictRevision, reopen, serious bool) ([]cirun.VerdictRevision, error) {
	now := time.Now().UTC()
	revs := make([]cirun.VerdictRevision, 0, len(revisions))
	for _, rev := range revisions {
		run := byID[rev.RunID]
		rev.TenantID = tenantID
		rev.Revision = run.CurrentRevision() + 1
		rev.Reopened, rev.Serious = reopen, serious
		if rev.CreatedAt.IsZero() {
			rev.CreatedAt = now
		}
		if run.VerdictRevision == 0 && len(run.VerdictDetail) > 0 {
			at := time.Time{}
			if run.EvaluatedAt != nil {
				at = *run.EvaluatedAt
			}
			if err := insertRevisionTx(ctx, tx, cirun.VerdictRevision{TenantID: tenantID, RunID: run.ID, Revision: 1,
				Verdict: run.Verdict, Detail: run.VerdictDetail, Cause: cirun.RevisionCauseEvaluate, CreatedAt: at}); err != nil {
				return nil, err
			}
		}
		if err := insertRevisionTx(ctx, tx, rev); err != nil {
			return nil, err
		}
		res, err := tx.ExecContext(ctx, appendRevisionSQL,
			tenantID.String(), run.ID.String(), rev.Verdict, []byte(rev.Detail), rev.Revision, rev.CreatedAt)
		if err != nil {
			return nil, err
		}
		if err := requireOneRow(res, cirun.ErrRunNotFound); err != nil {
			return nil, err
		}
		revs = append(revs, rev)
	}
	return revs, nil
}

// releaseHoldsTx removes a person's holds and returns the held runs.
func releaseHoldsTx(ctx context.Context, tx *sql.Tx, tenantID, userID shared.ID) ([]shared.ID, error) {
	rows, err := tx.QueryContext(ctx, `DELETE FROM ci_reopen_holds WHERE tenant_id = $1 AND user_id = $2 RETURNING run_id`,
		tenantID.String(), userID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var runs []shared.ID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		runID, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		runs = append(runs, runID)
	}
	return runs, rows.Err()
}
