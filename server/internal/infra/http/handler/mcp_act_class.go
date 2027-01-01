package handler

// actClass says which limit of an hour a change counts against.
type actClass int

const (
	// actOther can reach a target, a ticket system or the scope.
	actOther actClass = iota
	// actWork is work that stays inside: what it changes on findings can be
	// put back (statuses, comments, asking for an approval), and a pentest
	// draft is published by a person.
	actWork
)

// The names of the tools that change something.
const (
	toolNameAddFindingComment    = "add_finding_comment"
	toolNameUpdateFindings       = "update_findings"
	toolNameProposeFindingStatus = "propose_finding_status"
	toolNameWithdrawRequest      = "withdraw_request"
	toolNameReportFix            = "report_fix"
	toolNameDraftPentestFinding  = "draft_pentest_finding"
	toolNameUndoChange           = "undo_change"
	toolNameRequestRetest        = "request_retest"
	toolNameSaveTasks            = "save_tasks"
	toolNameMarkDuplicate        = "mark_duplicate"
	toolNameRequestSeverity      = "request_severity"
)

// mcpActClasses is the class of every tool that changes data, reviewed here and
// nowhere else. A test fails for a changing tool that is not named; a name
// missing here is counted as actOther. A tool is actWork only when no argument
// of it reaches a target, a ticket system, the scope or a setting.
var mcpActClasses = map[string]actClass{ //nolint:gochecknoglobals // the one reviewed table
	toolNameAddFindingComment:    actWork,
	toolNameUpdateFindings:       actWork,
	toolNameProposeFindingStatus: actWork,
	toolNameWithdrawRequest:      actWork,
	toolNameUndoChange:           actWork,
	toolNameDraftPentestFinding:  actWork,
	// A task can be changed back, and one call groups thousands of findings.
	toolNameSaveTasks:       actWork,
	toolNameRequestSeverity: actWork,
	// A fix claim queues a check that reaches the target.
	toolNameReportFix: actOther,
	// A check reaches the target.
	toolNameRequestRetest: actOther,
	// A merge cannot be put back.
	toolNameMarkDuplicate: actOther,
}

func classOfAct(tool string) actClass { return mcpActClasses[tool] }
