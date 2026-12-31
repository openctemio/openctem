package handler

// actClass says which limits a change counts against.
type actClass int

const (
	// actOther is counted by the changes of an hour and a day.
	actOther actClass = iota
	// actWork is work on findings that can be put back (statuses, comments,
	// asking for an approval). A person may have thousands of findings, so it
	// is bounded by the records of a day and the request budget only.
	actWork
)

// mcpActClasses is the class of every tool that changes data, reviewed here and
// nowhere else. A test fails for a changing tool that is not named; a name
// missing here is counted as actOther. A tool is actWork only when no argument
// of it reaches a target, a ticket system, the scope or a setting.
var mcpActClasses = map[string]actClass{ //nolint:gochecknoglobals // the one reviewed table
	"add_finding_comment":    actWork,
	"update_findings":        actWork,
	"propose_finding_status": actWork,
	"withdraw_request":       actWork,
	// A fix claim queues a check that reaches the target.
	"report_fix":            actOther,
	"draft_pentest_finding": actOther,
}

func classOfAct(tool string) actClass { return mcpActClasses[tool] }
