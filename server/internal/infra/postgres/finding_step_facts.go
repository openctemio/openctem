package postgres

import "github.com/openctemio/openctem/server/pkg/domain/vulnerability"

// Who took each step on a finding since it was last reopened
// (docs/specs/reviewer-and-fixer.md). Parts of the page facts statement; page
// is its CTE. Campaign findings name nobody: the condition on the source is
// also what keeps these names from a campaign's client.

// recordedNameSQL is the name a record kept, never an address.
func recordedNameSQL(column string) string {
	return `CASE WHEN ` + column + ` LIKE '%@%' THEN '' ELSE COALESCE(` + column + `, '') END`
}

// activityActorSQL is the vulnerability.FindingActor of the timeline entry a
// with its label l; reason is that of an automatic step.
func activityActorSQL(a, reason string) string {
	via := labelJSONSQL(a + ".created_at")
	name := recordedNameSQL(a + ".actor_name")
	tool := `split_part(` + a + `.actor_name, ':', 1)`
	return `CASE
		WHEN ` + a + `.actor_type IN ('user', 'ai') AND ` + a + `.actor_id IS NOT NULL THEN
			json_build_object('Kind', 'person', 'UserID', ` + a + `.actor_id, 'Name', ` + name + `, 'Via', ` + via + `)
		WHEN ` + a + `.actor_type = 'user' THEN json_build_object('Kind', 'former_member', 'Name', ` + name + `, 'Via', ` + via + `)
		WHEN ` + a + `.actor_type = 'integration' THEN json_build_object('Kind', 'tracker',
			'Tool', CASE WHEN ` + tool + ` IN ('jira', 'github', 'gitlab') THEN ` + tool + ` ELSE '' END,
			'Account', CASE WHEN ` + tool + ` IN ('github', 'gitlab') THEN split_part(` + a + `.actor_name, ':', 2) ELSE '' END)
		ELSE json_build_object('Kind', 'automatic', 'Reason', ` + reason + `, 'Via', ` + via + `) END`
}

// requestActorSQL is the actor of a record that keeps only a user id: nobody
// there means an account that is gone, unless automatic says otherwise.
func requestActorSQL(user, automatic, via string) string {
	return `CASE WHEN ` + automatic + ` THEN json_build_object('Kind', 'automatic')
		WHEN ` + user + ` IS NOT NULL THEN json_build_object('Kind', 'person', 'UserID', ` + user + `, 'Via', ` + via + `)
		ELSE json_build_object('Kind', 'former_member', 'Via', ` + via + `) END`
}

// verifiedReasonSQL is why the platform closed a finding, by how the fix was
// verified; empty when that says nothing of it.
const verifiedReasonSQL = `CASE f.verification WHEN 'retest' THEN 'retest' WHEN 'covered_scan' THEN 'covered_scan'
	WHEN 'source_reported' THEN 'source' WHEN 'vex_statement' THEN 'vex' ELSE '' END`

func stepFactsSQL(tenant string) []string {
	return []string{fixReportFactSQL(tenant), retestFactSQL(tenant), approvalFactSQL(tenant), closeFactSQL(tenant)}
}

// roundAtColumn is when the finding was last reopened, the start of its present
// round. It reads the finding's timeline: for one finding, not for a list.
func roundAtColumn(tenant string) string {
	return `(SELECT a.created_at FROM finding_activities a
				WHERE a.tenant_id = ` + tenant + ` AND a.finding_id = f.id AND ` + vulnerability.ReopenSQL("a") + `
				ORDER BY a.created_at DESC LIMIT 1) AS round_at`
}

// sinceRound keeps what belongs to the finding's present round.
func sinceRound(column string) string {
	return `(f.round_at IS NULL OR ` + column + ` >= f.round_at)`
}

func fixReportFactSQL(tenant string) string {
	return `SELECT f.id, json_build_object('FixReported', json_build_object('At', x.created_at, 'By', ` + activityActorSQL("x", `''`) + `)), ARRAY[x.actor_id, l.person_id]
		FROM page f
		JOIN LATERAL (SELECT a.* FROM finding_activities a WHERE a.tenant_id = ` + tenant + ` AND a.finding_id = f.id
				AND a.changes->>'new_status' = 'fix_applied' AND a.changes->>'old_status' IS DISTINCT FROM 'fix_applied'
			ORDER BY a.created_at DESC, a.id DESC LIMIT 1) x ON ` + sinceRound("x.created_at") + `
		LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = x.via_id
		WHERE f.source <> 'pentest'`
}

// retestFactSQL: a retest that waits comes before any finished one.
func retestFactSQL(tenant string) string {
	return `SELECT f.id, json_build_object('Retest', json_build_object('Pending', x.status = 'pending', 'Outcome', COALESCE(x.outcome, ''),
			'At', COALESCE(x.completed_at, x.created_at),
			'RequestedBy', ` + requestActorSQL("x.requested_by", "x.trigger <> 'manual'", labelJSONSQL("x.created_at")) + `)), ARRAY[x.requested_by, l.person_id]
		FROM page f
		JOIN LATERAL (SELECT r.* FROM finding_retests r WHERE r.tenant_id = ` + tenant + ` AND r.finding_id = f.id
				AND (r.status = 'completed' OR (r.status = 'pending' AND r.deadline_at > now()))
			ORDER BY (r.status = 'pending') DESC, r.created_at DESC, r.id DESC LIMIT 1) x
			ON x.status = 'pending' OR ` + sinceRound("x.created_at") + `
		LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = x.via_id
		WHERE f.source <> 'pentest'`
}

// approvalFactSQL: the requester's label is the request's, the approver's that
// of their entry on the timeline.
func approvalFactSQL(tenant string) string {
	return `SELECT f.id, json_build_object('Approval', json_build_object('At', x.approved_at,
			'ApprovedBy', ` + requestActorSQL("x.approved_by", "FALSE", labelJSONSQL("x.approved_at")) + `,
			'RequestedBy', (SELECT ` + requestActorSQL("x.requested_by", "x.requested_by_actor IS NOT NULL", labelJSONSQL("x.created_at")) + `
				FROM (SELECT 1) one LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = x.via_id))),
			ARRAY[x.approved_by, x.requested_by, l.person_id, (SELECT rl.person_id FROM via_labels rl WHERE rl.tenant_id = ` + tenant + ` AND rl.id = x.via_id)]
		FROM page f
		JOIN LATERAL (SELECT p.* FROM finding_status_approvals p WHERE p.tenant_id = ` + tenant + ` AND p.finding_id = f.id
				AND p.status = 'approved' AND p.approved_at IS NOT NULL
			ORDER BY p.approved_at DESC, p.id DESC LIMIT 1) x ON ` + sinceRound("x.approved_at") + `
		LEFT JOIN LATERAL (SELECT a.via_id FROM finding_activities a WHERE a.tenant_id = ` + tenant + ` AND a.finding_id = f.id
				AND a.activity_type = 'approval_approved' AND a.changes->>'approval_id' = x.id::text LIMIT 1) said ON TRUE
		LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = said.via_id
		WHERE f.source <> 'pentest'`
}

// closeFactSQL reads the entry that closed the finding; without one, who the
// finding says resolved it, or how it was verified, or nothing.
func closeFactSQL(tenant string) string {
	imported := `CASE WHEN x.actor_name LIKE '%import%' THEN 'import' ELSE ` + verifiedReasonSQL + ` END`
	return `SELECT f.id, json_build_object('Closed', json_build_object('At', COALESCE(x.created_at, f.resolved_at), 'By', CASE
				WHEN x.id IS NOT NULL THEN ` + activityActorSQL("x", imported) + `
				WHEN f.resolved_by IS NOT NULL THEN json_build_object('Kind', 'person', 'UserID', f.resolved_by)
				WHEN ` + verifiedReasonSQL + ` <> '' THEN json_build_object('Kind', 'automatic', 'Reason', ` + verifiedReasonSQL + `)
				ELSE json_build_object('Kind', 'unknown') END)),
			ARRAY[x.actor_id, f.resolved_by, l.person_id]
		FROM page f
		LEFT JOIN LATERAL (SELECT a.* FROM finding_activities a WHERE a.tenant_id = ` + tenant + ` AND a.finding_id = f.id
				AND ((a.changes->>'new_status' = f.status AND a.changes->>'old_status' IS DISTINCT FROM f.status)
					OR (a.activity_type = 'approval_approved' AND a.changes->>'requested_status' = f.status))
				AND ` + sinceRound("a.created_at") + `
			ORDER BY a.created_at DESC, a.id DESC LIMIT 1) x ON TRUE
		LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = x.via_id
		WHERE f.source <> 'pentest' AND ` + vulnerability.ClosedStatusSQL("f.status")
}
