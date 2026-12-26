package postgres

// Suppression rules under the approval policy
// (server/docs/rfcs/RFC-111-approval-policy.md): the facts and owners over the
// open findings a rule matches, the rule approvers, and sign-offs. Every
// query is scoped to the rule's tenant.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
)

// signoffSubjectRule is the subject type of a suppression rule's sign-offs.
const signoffSubjectRule = "suppression_rule"

// RuleSignoffs lists the sign-offs of a rule made since its content last
// changed.
func (r *SuppressionRepository) RuleSignoffs(ctx context.Context, tenantID, ruleID shared.ID) ([]approvalpolicy.Signoff, error) {
	var (
		status    string
		updatedAt time.Time
	)
	err := r.db.QueryRowContext(ctx, `SELECT status, updated_at FROM suppression_rules WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), ruleID.String()).Scan(&status, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, suppression.ErrRuleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read suppression rule: %w", err)
	}
	since, err := signoffsCountSince(ctx, r.db, ruleID, status, updatedAt)
	if err != nil {
		return nil, err
	}
	return listSignoffsSince(ctx, r.db, tenantID, signoffSubjectRule, ruleID, since)
}

// signoffsCountSince is the time from which the sign-offs of a rule count:
// they approved its content, so an edit voids the earlier ones. A pending
// rule's updated_at is its last edit. A rule in force is not edited, but its
// approval and a cleared review flag move updated_at, so its last edit is
// read from its trail (zero: never edited).
func signoffsCountSince(ctx context.Context, q executor, ruleID shared.ID, status string, updatedAt time.Time) (time.Time, error) {
	if status != string(suppression.RuleStatusApproved) {
		return updatedAt, nil
	}
	var at sql.NullTime
	err := q.QueryRowContext(ctx, `SELECT max(created_at) FROM suppression_rule_audit
		WHERE suppression_rule_id = $1 AND action = 'updated'
		  AND details ?| ARRAY['rule_id', 'tool_name', 'path_pattern', 'name', 'description', 'expires_at']`, ruleID.String()).Scan(&at)
	if err != nil {
		return time.Time{}, fmt.Errorf("read when the suppression rule last changed: %w", err)
	}
	return at.Time, nil
}

// RuleEditors lists the people who changed the rule id, the tool or the path
// of the rule since it was made (see suppression.signoffRepository). The rows
// are written in the same transaction as the change.
func (r *SuppressionRepository) RuleEditors(ctx context.Context, tenantID, ruleID shared.ID) ([]shared.ID, error) {
	ids, err := r.uuidColumn(ctx, `
		SELECT DISTINCT a.actor_id::text
		FROM suppression_rule_audit a
		JOIN suppression_rules sr ON sr.id = a.suppression_rule_id
		WHERE sr.tenant_id = $1 AND sr.id = $2
		  AND a.action = 'updated' AND a.actor_id IS NOT NULL
		  AND a.details ?| ARRAY['rule_id', 'tool_name', 'path_pattern']`, tenantID.String(), ruleID.String())
	if err != nil {
		return nil, fmt.Errorf("read who changed the suppression rule: %w", err)
	}
	return ids, nil
}

// ApproveWithSignoff records one approval of a rule and approves the rule
// when it completes it (see suppression.signoffRepository).
func (r *SuppressionRepository) ApproveWithSignoff(ctx context.Context, rule *suppression.Rule, reviewedUpdatedAt time.Time,
	decide func(prior []approvalpolicy.Signoff) (suppression.SignoffDecision, error), finish func() error,
	details map[string]any, limit int,
) (suppression.ApplyResult, suppression.SignoffDecision, error) {
	var (
		res suppression.ApplyResult
		d   suppression.SignoffDecision
	)
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		status, updatedAt, err := lockApprovableRule(ctx, tx, rule, reviewedUpdatedAt)
		if err != nil {
			return err
		}
		since, err := signoffsCountSince(ctx, tx, rule.ID(), status, updatedAt)
		if err != nil {
			return err
		}
		// Sign-offs made before the rule last changed approved other
		// content: they no longer count and are removed.
		if _, err := tx.ExecContext(ctx, `DELETE FROM approval_signoffs
			WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3 AND created_at < $4`,
			rule.TenantID().String(), signoffSubjectRule, rule.ID().String(), since); err != nil {
			return fmt.Errorf("drop stale sign-offs: %w", err)
		}
		prior, err := listSignoffsSince(ctx, tx, rule.TenantID(), signoffSubjectRule, rule.ID(), since)
		if err != nil {
			return err
		}
		if d, err = decide(prior); err != nil {
			return err
		}
		rec := d.Record
		if err := insertSignoff(ctx, tx, rule.TenantID(), signoffSubjectRule, rule.ID(),
			signoffRow{rec.UserID, rec.SecurityPool, rec.PoolFallback, rec.StepUp}); err != nil {
			return err
		}
		if !d.Complete {
			return r.recordAuditInTx(ctx, tx, rule.ID(), "signed", &rec.UserID, map[string]any{
				"approvals_collected": d.Collected, "security_pool": rec.SecurityPool, "step_up": rec.StepUp,
			})
		}
		if err := finish(); err != nil {
			return err
		}
		res, err = r.approveLockedInTx(ctx, tx, rule, rec.UserID, details, limit)
		return err
	})
	if err != nil {
		return suppression.ApplyResult{}, suppression.SignoffDecision{}, err
	}
	if d.Complete {
		observeSuppressionHits("approval", res.Applied)
	}
	return res, d, nil
}

// lockApprovableRule locks the stored rule and checks it is still the version
// the approver reviewed, waiting for its first approval or, for a rule in
// force that more people approve (Rule.RaisedFrom), still in force: two
// concurrent approvals, or an edit between the service's read and this write,
// must not both pass.
func lockApprovableRule(ctx context.Context, tx *sql.Tx, rule *suppression.Rule, reviewedUpdatedAt time.Time) (status string, updatedAt time.Time, err error) {
	var ended bool
	err = tx.QueryRowContext(ctx, `
		SELECT status, updated_at, COALESCE(expires_at <= now(), false) FROM suppression_rules
		WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		rule.TenantID().String(), rule.ID().String()).Scan(&status, &updatedAt, &ended)
	if errors.Is(err, sql.ErrNoRows) {
		return "", updatedAt, suppression.ErrRuleNotFound
	}
	if err != nil {
		return "", updatedAt, fmt.Errorf("lock suppression rule: %w", err)
	}
	want := suppression.RuleStatusPending
	if rule.RaisedFrom() != "" {
		want = suppression.RuleStatusApproved
	}
	if status != string(want) || (ended && want == suppression.RuleStatusApproved) {
		return "", updatedAt, suppression.ErrRuleNotPending
	}
	if !updatedAt.Equal(reviewedUpdatedAt) {
		return "", updatedAt, suppression.ErrRuleChangedSinceReview
	}
	return status, updatedAt, nil
}

// OpenMatchFacts are the approval-policy facts of the open findings the rule
// matches on the assets scope admits (nil: all), at most limit.
func (r *SuppressionRepository) OpenMatchFacts(ctx context.Context, rule *suppression.Rule, scope suppression.ScopeFilter, limit int) ([]approvalpolicy.Facts, error) {
	ids, err := matchingOpenFindingsIn(ctx, r.db, rule, scope, limit)
	if err != nil {
		return nil, err
	}
	return r.findingFacts(ctx, rule.TenantID().String(), ids)
}

// FindingFacts are the approval-policy facts of one finding of the tenant.
func (r *SuppressionRepository) FindingFacts(ctx context.Context, tenantID, findingID shared.ID) (approvalpolicy.Facts, error) {
	facts, err := r.findingFacts(ctx, tenantID.String(), []string{findingID.String()})
	if err != nil {
		return approvalpolicy.Facts{}, err
	}
	if len(facts) == 0 {
		return approvalpolicy.Facts{}, shared.ErrNotFound
	}
	return facts[0], nil
}

// RulePolicyInputs reads what the approval policy needs about a rule: the
// facts of the open findings it matches now (at most limit), the owners of
// their assets and of the rule's asset, and the members who may approve
// rules (owners, administrators, and roles with
// findings:suppressions:approve, active memberships).
//
// The tier and the owners must come from every finding the rule matches, not
// a sample: a sample could miss the one critical finding or the one asset
// owner. A rule that matches more than limit open findings is refused as too
// broad (the caller narrows it) rather than judged on part of what it hides.
func (r *SuppressionRepository) RulePolicyInputs(ctx context.Context, rule *suppression.Rule, limit int) ([]approvalpolicy.Facts, []shared.ID, []shared.ID, error) {
	ids, err := matchingOpenFindings(ctx, r.db, rule, limit+1)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(ids) > limit {
		return nil, nil, nil, fmt.Errorf("%w: this rule matches more than %d open findings; narrow it (a tool, a rule id, a path or an asset) so its approvers can judge all of them",
			shared.ErrValidation, limit)
	}
	tenant := rule.TenantID().String()
	facts, err := r.findingFacts(ctx, tenant, ids)
	if err != nil {
		return nil, nil, nil, err
	}
	var ruleAsset any
	if a := rule.AssetID(); a != nil {
		ruleAsset = a.String()
	}
	owners, err := r.uuidColumn(ctx, `
		WITH assets_of AS (
			SELECT DISTINCT f.asset_id FROM findings f
			WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND f.asset_id IS NOT NULL
			UNION SELECT a.id FROM assets a WHERE a.tenant_id = $1 AND a.id = $3::uuid
		)
		SELECT ao.user_id::text FROM asset_owners ao JOIN assets_of x ON x.asset_id = ao.asset_id
		WHERE ao.user_id IS NOT NULL AND ao.ownership_type IN ('primary', 'secondary')
		UNION
		SELECT gm.user_id::text FROM asset_owners ao JOIN assets_of x ON x.asset_id = ao.asset_id
		JOIN groups g ON g.id = ao.group_id AND g.tenant_id = $1
		JOIN group_members gm ON gm.group_id = g.id
		WHERE ao.ownership_type IN ('primary', 'secondary')`, tenant, pq.Array(ids), ruleAsset)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read rule asset owners: %w", err)
	}
	approvers, err := r.uuidColumn(ctx, `
		SELECT DISTINCT tm.user_id::text
		FROM tenant_members tm
		WHERE tm.tenant_id = $1 AND tm.status = 'active'
		  AND ((SELECT ver.role FROM v_user_effective_role ver
		        WHERE ver.tenant_id = tm.tenant_id AND ver.user_id = tm.user_id) IN ('owner', 'admin')
		       OR EXISTS (SELECT 1 FROM v_user_role_grants ur
		                  JOIN role_permissions rp ON rp.role_id = ur.role_id
		                  WHERE ur.tenant_id = tm.tenant_id AND ur.user_id = tm.user_id AND rp.permission_id = $2))`,
		tenant, suppressionApprovePermission)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list rule approvers: %w", err)
	}
	return facts, owners, approvers, nil
}

// findingFacts reads the approval-policy facts of the listed findings of
// the tenant.
func (r *SuppressionRepository) findingFacts(ctx context.Context, tenant string, ids []string) ([]approvalpolicy.Facts, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.severity, COALESCE(f.priority_class, ''), COALESCE(f.is_in_kev, false), f.epss_score::float8,
		       COALESCE(f.validation_outcome = 'reproducible', false),
		       COALESCE(a.is_crown_jewel, false), COALESCE(`+asset.InternetFacingSQL("a")+`, false)
		FROM findings f
		LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`, tenant, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("read rule facts: %w", err)
	}
	defer rows.Close()
	facts := make([]approvalpolicy.Facts, 0, len(ids))
	for rows.Next() {
		var (
			f    approvalpolicy.Facts
			epss sql.NullFloat64
		)
		if err := rows.Scan(&f.Severity, &f.PriorityClass, &f.KEV, &epss, &f.ExploitValidated, &f.CrownJewel, &f.InternetExposed); err != nil {
			return nil, fmt.Errorf("scan rule facts: %w", err)
		}
		if epss.Valid {
			v := epss.Float64
			f.EPSS = &v
		}
		facts = append(facts, f)
	}
	return facts, rows.Err()
}

func (r *SuppressionRepository) uuidColumn(ctx context.Context, query string, args ...any) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}
