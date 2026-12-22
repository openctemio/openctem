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
	RecordRemediationTask     Record = "remediation_tasks"
	RecordRemediationEvent    Record = "remediation_task_events"
	RecordScanRun             Record = "scan_runs"
	RecordScanApprovalRequest Record = "scan_approval_requests"
	RecordPentestRetest       Record = "pentest_retests"
	RecordNotification        Record = "notifications"
	RecordNotificationOutbox  Record = "notification_outbox"
)

// Records lists every labeled record.
var Records = []Record{ //nolint:gochecknoglobals // fixed list
	RecordFindingActivity, RecordFindingComment, RecordFindingApproval, RecordSeverityRequest, RecordFindingRetest,
	RecordRemediationTask, RecordRemediationEvent, RecordScanRun, RecordScanApprovalRequest, RecordPentestRetest,
	RecordNotification, RecordNotificationOutbox,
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
	// Person is nil when the agent acted for nobody in particular, or when
	// that person's account is gone (FormerMember).
	Person       *Person
	FormerMember bool
}

// Contributor is an agent that worked on a record.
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
	// not in the map.
	LabelsOf(ctx context.Context, tenantID shared.ID, record Record, ids []shared.ID) (map[shared.ID]View, error)
	// ContributorsOfFinding lists the agents that worked on a finding, the
	// last one first.
	ContributorsOfFinding(ctx context.Context, tenantID, findingID shared.ID) ([]Contributor, error)
}
