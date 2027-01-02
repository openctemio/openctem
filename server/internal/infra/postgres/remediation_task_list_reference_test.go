package postgres

// The list conditions as they were before the visible member rows were read
// once (seenMembersSQL): each condition checks the access rule for the member
// rows of the task it looks at. Kept as the reference the equivalence test
// compares the list against. Do not use outside tests.

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

func refTaskListWhere(tenantID shared.ID, f remediation.TaskFilter, visible, client string) (string, []any) {
	args := []any{tenantID.String()}
	conds := []string{"t.tenant_id = $1"}
	next := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if len(f.States) > 0 {
		ss := make([]string, len(f.States))
		for i, s := range f.States {
			ss[i] = string(s)
		}
		conds = append(conds, "t.state = ANY("+next(pq.StringArray(ss))+"::text[])")
	}
	if f.AssigneeID != nil {
		p := next(f.AssigneeID.String())
		if f.Mine {
			conds = append(conds, "(t.assignee_user_id = "+p+" OR t.assignee_group_id IN (SELECT gm.group_id FROM group_members gm JOIN groups g ON g.id = gm.group_id AND g.tenant_id = t.tenant_id WHERE gm.user_id = "+p+"))")
		} else {
			conds = append(conds, "t.assignee_user_id = "+p)
		}
	}
	if f.GroupID != nil {
		conds = append(conds, "t.assignee_group_id = "+next(f.GroupID.String()))
	}
	if f.ActionID != nil {
		conds = append(conds, "t.action_id = "+next(f.ActionID.String()))
	}
	if f.ActionKind != "" {
		conds = append(conds, "a.kind = "+next(f.ActionKind))
	}
	if f.CampaignID != nil {
		conds = append(conds, "t.campaign_id = "+next(f.CampaignID.String()))
	}
	if f.NoCampaign {
		conds = append(conds, "t.campaign_id IS NULL")
	}
	if f.FindingID != nil {
		// Under a data scope the finding itself must be in scope: otherwise
		// the filter answers, for a finding the caller cannot see, which of
		// their visible tasks hold it.
		p := next(f.FindingID.String())
		scoped, scopeJoin := "", ""
		if f.Scope != nil {
			cond, scoped2 := taskViewScopeCond("ff.asset_id", "ff.id", f.Scope, args)
			args = scoped2
			scopeJoin = " JOIN findings ff ON ff.id = fm.finding_id AND ff.tenant_id = fm.tenant_id"
			scoped = " AND " + cond
		}
		conds = append(conds, "EXISTS (SELECT 1 FROM remediation_task_members fm"+scopeJoin+" WHERE fm.tenant_id = t.tenant_id AND fm.task_id = t.id AND fm.left_at IS NULL AND fm.finding_id = "+p+scoped+")")
	}
	if f.View != "" {
		states := f.View.States()
		ss := make([]string, 0, len(states))
		for _, s := range states {
			ss = append(ss, string(s))
		}
		conds = append(conds, "t.state = ANY("+next(pq.StringArray(ss))+"::text[])")
	}
	switch {
	case f.View == remediation.TaskViewDecide || f.Unassigned:
		conds = append(conds, "t.assignee_user_id IS NULL AND t.assignee_group_id IS NULL")
	case f.View == remediation.TaskViewDoing:
		conds = append(conds, "(t.assignee_user_id IS NOT NULL OR t.assignee_group_id IS NOT NULL)")
	}
	if len(f.Sources) > 0 {
		p := next(pq.StringArray(f.Sources))
		cond, scoped := memberFindingCond(f.Scope, visible, args)
		args = scoped
		conds = append(conds, "t.id IN (SELECT sm.task_id FROM remediation_task_members sm "+
			"JOIN findings sf ON sf.id = sm.finding_id AND sf.tenant_id = sm.tenant_id "+
			"WHERE sm.tenant_id = $1 AND sm.left_at IS NULL AND sf.source = ANY("+p+"::text[]) AND "+cond+")")
	}
	if f.Overdue {
		var cond string
		cond, args = refOverdueCond(f.Scope, visible, args)
		conds = append(conds, cond)
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		p := next("%" + escapeLikePattern(s) + "%")
		match := "t.title ILIKE " + p + " OR a.title ILIKE " + p
		if f.SearchPlaces {
			// Each arm of the union reads its own trigram index.
			cond, scoped := memberFindingCond(f.Scope, visible, args)
			args = scoped
			match += " OR t.id IN (SELECT sm.task_id FROM (" +
				"SELECT id FROM findings WHERE tenant_id = $1 AND file_path ILIKE " + p +
				" UNION SELECT id FROM findings WHERE tenant_id = $1 AND cve_id ILIKE " + p +
				" UNION SELECT pf.id FROM assets pa JOIN findings pf ON pf.asset_id = pa.id AND pf.tenant_id = pa.tenant_id" +
				" WHERE pa.tenant_id = $1 AND pa.name ILIKE " + p + ") hit" +
				" JOIN remediation_task_members sm ON sm.finding_id = hit.id AND sm.tenant_id = $1 AND sm.left_at IS NULL" +
				" JOIN findings sf ON sf.id = hit.id AND sf.tenant_id = $1 WHERE " + cond + ")"
		}
		conds = append(conds, "("+match+")")
	}
	if f.Via != "" {
		p := next(f.Via)
		conds = append(conds, "("+vialabel.MatchSQL("t.via_id", "$1", p)+
			" OR t.id IN (SELECT ve.task_id FROM remediation_task_events ve WHERE ve.tenant_id = $1 AND "+vialabel.MatchSQL("ve.via_id", "$1", p)+"))",
			"NOT "+client)
	}
	vis, args := taskVisibleCond(f.Scope, visible, args)
	if vis != sqlTrue {
		conds = append(conds, vis)
	}
	return strings.Join(conds, " AND "), args
}

func refOverdueCond(scope *shared.DataScope, visible string, args []any) (string, []any) {
	const stored = "t.deadline IS NOT NULL AND t.deadline < NOW()"
	// everyFinding is the stored figure being right for this reader: they see
	// every finding and the task holds none of an out-of-scope asset ($1 is
	// the tenant).
	everyFinding := sqlFalse
	if scope == nil && (visible == "" || visible == sqlTrue) {
		everyFinding = "NOT EXISTS (SELECT 1 FROM remediation_task_members om" +
			" JOIN findings oos ON oos.id = om.finding_id AND oos.tenant_id = om.tenant_id" +
			" WHERE oos.tenant_id = $1 AND oos.asset_out_of_scope AND om.task_id = t.id AND om.left_at IS NULL)"
	}
	cond, args := memberFindingCond(scope, visible, args)
	args = append(args, closedStatusArray())
	closed := fmt.Sprintf("$%d", len(args))
	return stored + " AND (t.deadline_source = '" + string(remediation.DeadlineSourceCampaign) + "' OR t.manual_deadline < NOW()" +
		" OR " + everyFinding +
		" OR EXISTS (SELECT 1 FROM remediation_task_members sm" +
		" JOIN findings sf ON sf.id = sm.finding_id AND sf.tenant_id = sm.tenant_id" +
		" WHERE sm.tenant_id = t.tenant_id AND sm.task_id = t.id AND sm.left_at IS NULL AND sm.role = 'primary'" +
		" AND sf.status <> ALL(" + closed + "::text[]) AND sf.sla_deadline < NOW() AND NOT sf.asset_out_of_scope AND " + cond + "))", args
}

func refUrgencyQuery(ctx context.Context, tenantID shared.ID, f remediation.TaskFilter, limit, offset int) (string, []any) {
	where, args := refTaskListWhere(tenantID, f, pentestVisibilityCond(ctx, "sf", "t.tenant_id"), taskClientCond(ctx))
	visible := pentestVisibilityCond(ctx, "f", "$1")

	// What the recompute stored.
	cols := struct{ rank, exploited, blocked, public, deadline, open string }{
		"t.top_priority", "t.exploited", "t.blocked", "t.public_repo", "t.deadline", "(t.member_count - t.closed_count)",
	}
	cond, scoped := taskViewScopeCond("f.asset_id", "f.id", f.Scope, args)
	args = scoped
	args = append(args, closedStatusArray())
	closed := fmt.Sprintf("$%d", len(args))
	cond += " AND " + visible
	// The deadline the reader is shown: their findings', the task's own and
	// the campaign's.
	deadline := "CASE WHEN t.deadline_source = '" + string(remediation.DeadlineSourceCampaign) +
		"' THEN t.deadline ELSE LEAST(v.sla, t.manual_deadline) END"
	// What the reader's own findings say; a task where they have no open one
	// says nothing.
	live := struct{ rank, exploited, public, open string }{
		"COALESCE(v.rank, " + strconv.Itoa(remediation.RankNothingOpen) + ")",
		"COALESCE(v.exploited, false)", "COALESCE(v.public_repo, false)", "COALESCE(v.open, 0)",
	}
	var with, join string
	if f.Scope == nil {
		// Only the pentest rule and out-of-scope assets separate this reader
		// from the stored figures, so only the tasks holding such a finding
		// ("h") are read live.
		held := `SELECT pm.task_id FROM findings pf
			JOIN remediation_task_members pm ON pm.finding_id = pf.id AND pm.tenant_id = pf.tenant_id
			WHERE pf.tenant_id = $1 AND pf.asset_out_of_scope AND pm.left_at IS NULL`
		if visible != sqlTrue {
			held += ` UNION SELECT pm.task_id FROM findings pf
				JOIN remediation_task_members pm ON pm.finding_id = pf.id AND pm.tenant_id = pf.tenant_id
				WHERE pf.tenant_id = $1 AND pf.source = 'pentest' AND pm.left_at IS NULL`
		}
		cond += " AND tm.task_id = ANY(ARRAY(SELECT task_id FROM h))"
		with = "WITH h (task_id) AS (" + held + "), "
		join = " LEFT JOIN (SELECT DISTINCT task_id FROM h) hd ON hd.task_id = t.id"
		pick := func(live, stored string) string {
			return "CASE WHEN hd.task_id IS NULL THEN " + stored + " ELSE " + live + " END"
		}
		cols.rank = pick(live.rank, cols.rank)
		cols.exploited = pick(live.exploited, cols.exploited)
		cols.public = pick(live.public, cols.public)
		cols.deadline = pick(deadline, cols.deadline)
		cols.open = pick(live.open, cols.open)
	} else {
		// Blocked is a fact of the whole task, so it is not read for a
		// reader who sees part of it.
		cols.rank, cols.exploited, cols.public, cols.open = live.rank, live.exploited, live.public, live.open
		cols.blocked = sqlFalse
		cols.deadline = deadline
		with = "WITH "
	}
	with += "v (task_id, rank, exploited, public_repo, sla, open) AS (" + liveSignalsSQL(closed, cond) + ") "
	join += " LEFT JOIN v ON v.task_id = t.id"
	return with + "SELECT " + taskSelectCols + ", " +
		cols.rank + " AS u_rank, " + cols.exploited + " AS u_exploited, " + cols.blocked + " AS u_blocked, " +
		cols.public + " AS u_public, " + cols.deadline + " AS u_deadline, " + cols.open + " AS u_open" +
		taskFrom + join + " WHERE " + where +
		" ORDER BY u_rank ASC NULLS LAST, u_exploited DESC, u_blocked ASC, u_public DESC," +
		" u_deadline ASC NULLS LAST, u_open DESC, t.id" +
		fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset), args
}
