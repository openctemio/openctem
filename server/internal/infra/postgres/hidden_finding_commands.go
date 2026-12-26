package postgres

import "github.com/openctemio/openctem/server/pkg/domain/campaignaccess"

// hiddenFindingCommandsSQL is a subquery selecting the ids of the tenant's
// commands about a pentest finding the user may not see
// (campaignaccess.HiddenFindingsSQL): an AI analysis job, a retest's check or
// reach command, a validate job. These are the links
// CommandLogRepository.SubjectFindings follows. It holds no NULL (it is used
// with NOT IN) and never refers to an outer row.
//
// DISTINCT is for the planner: it expects far more rows of the joins than there
// are, does not hash a list that long, and reads all of it again for every
// command. That took minutes for 200,000 commands.
func hiddenFindingCommandsSQL(tenantExpr, userExpr string) string {
	return `WITH hidden AS MATERIALIZED (` + campaignaccess.HiddenFindingsSQL(tenantExpr, userExpr) + `)
		SELECT DISTINCT command_id FROM (
		SELECT ar.command_id FROM ai_runs ar JOIN hidden ON hidden.id = ar.subject_id
		 WHERE ar.tenant_id = ` + tenantExpr + ` AND ar.subject_type = 'finding' AND ar.command_id IS NOT NULL
		UNION ALL
		SELECT fr.check_command_id FROM finding_retests fr JOIN hidden ON hidden.id = fr.finding_id
		 WHERE fr.tenant_id = ` + tenantExpr + ` AND fr.check_command_id IS NOT NULL
		UNION ALL
		SELECT fr.reach_command_id FROM finding_retests fr JOIN hidden ON hidden.id = fr.finding_id
		 WHERE fr.tenant_id = ` + tenantExpr + ` AND fr.reach_command_id IS NOT NULL
		UNION ALL
		SELECT vc.id FROM commands vc JOIN hidden ON hidden.id::text = lower(vc.payload->>'finding_id')
		 WHERE vc.tenant_id = ` + tenantExpr + ` AND vc.type = 'validate') hc`
}

// visibleFindingCommandSQL is the condition that the command under alias is
// not about a pentest finding the user may not see.
func visibleFindingCommandSQL(alias, tenantExpr, userExpr string) string {
	return alias + ".id NOT IN (" + hiddenFindingCommandsSQL(tenantExpr, userExpr) + ")"
}
