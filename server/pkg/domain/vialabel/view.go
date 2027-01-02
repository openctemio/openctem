package vialabel

import (
	"context"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Record is a kind of labeled record, named after its table.
type Record string

// The labeled records.
const (
	RecordFindingActivity     Record = "finding_activities"
	RecordFindingComment      Record = "finding_comments"
	RecordFindingApproval     Record = "finding_status_approvals"
	RecordSeverityRequest     Record = "finding_severity_requests"
	RecordFindingRetest       Record = "finding_retests"
	RecordFindingAIResult     Record = "finding_ai_results"
	RecordRemediationTask     Record = "remediation_tasks"
	RecordRemediationEvent    Record = "remediation_task_events"
	RecordScanRun             Record = "scan_runs"
	RecordScanApprovalRequest Record = "scan_approval_requests"
	RecordPentestRetest       Record = "pentest_retests"
	RecordNotification        Record = "notifications"
	RecordNotificationOutbox  Record = "notification_outbox"
	RecordAssetStateChange    Record = "asset_state_history"
)

// Records lists every labeled record.
var Records = []Record{ //nolint:gochecknoglobals // fixed list
	RecordFindingActivity, RecordFindingComment, RecordFindingApproval, RecordSeverityRequest, RecordFindingRetest,
	RecordRemediationTask, RecordRemediationEvent, RecordScanRun, RecordScanApprovalRequest, RecordPentestRetest,
	RecordNotification, RecordNotificationOutbox, RecordFindingAIResult, RecordAssetStateChange,
}

// Known reports whether r is a labeled record.
func (r Record) Known() bool { return slices.Contains(Records, r) }

// Person is the person an agent acted for.
type Person struct {
	ID   shared.ID
	Name string
}

// View is a stored label as it is shown.
type View struct {
	ID        shared.ID
	Kind      Kind
	Name      string
	Publisher string
	Verified  bool
	Suggested bool
	// Automatic: nobody gave the agent this work; Person then is who answered
	// for it at the time.
	Automatic bool
	// Person is nil when the agent acted for nobody in particular, or when
	// that person's account is gone (FormerMember). The name is the one the
	// person had when the record was written.
	Person       *Person
	FormerMember bool
}

// Contributor is an AI agent that worked on a finding. The view is its last
// label; without a person when it acted for several.
type Contributor struct {
	View
	FirstAt time.Time
	LastAt  time.Time
	Actions int
}

// Reader reads stored labels, always within one organization. The caller has
// checked that the reader may open the records.
type Reader interface {
	// LabelsOf returns the labels of the given rows; rows without one are
	// not in the map. A viewer who reads a row as the client of a pentest
	// campaign gets none for it: which agents the team uses is the team's.
	LabelsOf(ctx context.Context, tenantID shared.ID, viewer shared.FindingViewer, record Record, ids []shared.ID) (map[shared.ID]View, error)
	// ContributorsOf lists, by finding, the AI agents that worked on it, the
	// last one first and each once; API keys are not listed. A viewer who
	// reads a finding as the client of its campaign gets none.
	ContributorsOf(ctx context.Context, tenantID shared.ID, viewer shared.FindingViewer, findingIDs []shared.ID) (map[shared.ID][]Contributor, error)
}
