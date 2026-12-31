package ingestreport

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CommandCoverage is what is known about one scan command's run, for
// coverage-scoped auto-resolve: the command's own state and every v2 report
// the sensor filed under it.
type CommandCoverage struct {
	CommandType   string
	CommandStatus string
	// Result is the command's completion result as the sensor sent it (may
	// carry exit_code).
	Result json.RawMessage
	// CompletedAt is when the command completed (zero when unknown).
	CompletedAt time.Time
	// ProfileID is the scan profile of the scan configuration that queued the
	// command, "" when there is none (ad-hoc and workflow-step commands).
	ProfileID string
	Reports   []CoverageReport
}

// CoverageReport is one v2 report filed under a command.
type CoverageReport struct {
	ReportID        string
	SensorID        shared.ID
	State           State
	ToolName        string
	Header          json.RawMessage
	SegmentOutcomes map[string]SegmentOutcome
	TouchedAssetIDs []shared.ID
	// RanAgain: the report failed once and ran again later, so newer scans may
	// have looked since. What it does not list proves nothing.
	RanAgain bool
	// Integrity is how the report proved it is complete
	// (protov2.Integrity*).
	Integrity string
}

// CoverageQuery selects the open, non-repository findings that a covered run
// could close: the tool's findings on the assets the run covered, last seen by
// a run of the same scan profile, and not seen by this run.
type CoverageQuery struct {
	AssetIDs  []shared.ID
	ToolName  string
	ProfileID string
	// Branch is the default branch a repository run scanned: the run proves
	// nothing about another branch. "" when its reports do not name it.
	Branch string
	// SeenScanIDs are this run's report ids: a finding whose scan_id is one of
	// them was reported by this run and stays open.
	SeenScanIDs []string
	// CommandID is the command whose run is evaluated. Its receipt decides
	// what the run did not report: a finding with an action row on the
	// receipt was reported, whatever its scan_id says now. Without a
	// complete receipt nothing is a candidate (ErrReceiptIncomplete).
	CommandID shared.ID
	// CoveredTargets are the command's targets the run covered. A finding
	// closes only when they show that its own place was looked at again
	// (RunPlaces); none closes nothing.
	CoveredTargets []string
	// TemplatesDigest is the template release digest every report of the
	// run scanned with (tool.properties.content, nuclei-templates); "" when
	// none was reported or the reports disagree. A candidate whose last
	// sighting recorded another release is not proven fixed (research/18
	// O6): it becomes stale (observation) instead.
	TemplatesDigest string
	// KeepInformational leaves the informational findings (severity info or
	// none) out of the candidates: the run filed its info matches as
	// exposures, so not reporting one as a finding proves nothing.
	KeepInformational bool
}

// CIRunPlace is the place of a CI run among the runs of its branch.
type CIRunPlace struct {
	// StartedAt is when the run's first job identified itself, by the
	// platform's clock: its reports saw nothing earlier.
	StartedAt time.Time
	// Older: a newer pipeline of the branch reported already.
	Older bool
	// OlderForTool: one did with the report's tool.
	OlderForTool bool
}

// CIRunCoverageQuery selects what one tool of a judged CI run did not
// report on the run's repository. The pipeline stands in for the scan
// profile: the finding's last sighting must be a run of the same pipeline.
type CIRunCoverageQuery struct {
	RepositoryID shared.ID
	ToolName     string
	// Sources limits the query to findings of these sources (what the run's
	// reports of the tool scanned); empty selects nothing.
	Sources    []string
	RunID      shared.ID
	PipelineID shared.ID
}

// ErrReceiptIncomplete means the receipt that decides absence is missing or
// does not list every finding the source reported (past its action cap): it
// cannot prove that anything was not reported, so nothing is closed.
var ErrReceiptIncomplete = errors.New("ingest receipt missing or incomplete: absence cannot be decided")
