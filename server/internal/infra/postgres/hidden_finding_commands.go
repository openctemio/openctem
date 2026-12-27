package postgres

import "github.com/openctemio/openctem/server/pkg/domain/campaignaccess"

// hiddenFindingCommandsSQL is a subquery selecting the ids of the tenant's
// commands about a pentest finding the user may not see
// (campaignaccess.HiddenFindingsSQL): an AI analysis job, a retest's check or
// reach command, a validate job. These are the links
// CommandLogRepository.SubjectFindings follows. It holds no NULL (it is used
// with NOT IN) and never refers to an outer row.
//
// DISTINCT and the validate jobs' IN are for the planner: a list it expects to be
// too long is not hashed but read again for every command. That took minutes for
// 200,000 commands.
func hiddenFindingCommandsSQL(tenantExpr, userExpr string) string {
	return hiddenAmongSQL(tenantExpr, userExpr, "")
}

// hiddenAmongSQL is hiddenFindingCommandsSQL for the commands in the uuid array
// amongExpr only; for all of them when it is empty.
func hiddenAmongSQL(tenantExpr, userExpr, amongExpr string) string {
	among := func(col string) string {
		if amongExpr == "" {
			return ""
		}
		return " AND " + col + " = ANY(" + amongExpr + ")"
	}
	return `WITH hidden AS MATERIALIZED (` + campaignaccess.HiddenFindingsSQL(tenantExpr, userExpr) + `)
		SELECT DISTINCT command_id FROM (
		SELECT ar.command_id FROM ai_runs ar JOIN hidden ON hidden.id = ar.subject_id
		 WHERE ar.tenant_id = ` + tenantExpr + ` AND ar.subject_type = 'finding' AND ar.command_id IS NOT NULL` + among("ar.command_id") + `
		UNION ALL
		SELECT fr.check_command_id FROM finding_retests fr JOIN hidden ON hidden.id = fr.finding_id
		 WHERE fr.tenant_id = ` + tenantExpr + ` AND fr.check_command_id IS NOT NULL` + among("fr.check_command_id") + `
		UNION ALL
		SELECT fr.reach_command_id FROM finding_retests fr JOIN hidden ON hidden.id = fr.finding_id
		 WHERE fr.tenant_id = ` + tenantExpr + ` AND fr.reach_command_id IS NOT NULL` + among("fr.reach_command_id") + `
		UNION ALL
		SELECT vc.id FROM commands vc
		 WHERE vc.tenant_id = ` + tenantExpr + ` AND vc.type = 'validate'` + among("vc.id") + `
		   AND lower(vc.payload->>'finding_id') IN (SELECT id::text FROM hidden)) hc`
}

// visibleFindingCommandSQL is the condition that the command under alias is
// not about a pentest finding the user may not see.
func visibleFindingCommandSQL(alias, tenantExpr, userExpr string) string {
	return alias + ".id NOT IN (" + hiddenFindingCommandsSQL(tenantExpr, userExpr) + ")"
}
