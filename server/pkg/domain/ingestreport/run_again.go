package ingestreport

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Running a failed report again (docs/specs/failed-report-runs-again.md).

// Retention is how long a failed report and its sealed data are kept from its
// first failure, and how long every other finished report and job is kept.
const Retention = 30 * 24 * time.Hour

// FailReason is why a report failed. A code: it never carries words of the
// report or of the database.
type FailReason string

const (
	// FailNotSaved: the server could not save it. It runs again by itself.
	FailNotSaved FailReason = "not_saved"
	// FailSensorNotTrusted: its sensor is revoked, disabled or gone. The
	// server never runs it again by itself.
	FailSensorNotTrusted FailReason = "sensor_not_trusted"
	// FailRunNotCurrent: the sensor no longer holds the run it reports for.
	// The server never runs it again by itself.
	FailRunNotCurrent FailReason = "run_not_current"
)

// Failure is one failure of a report.
type Failure struct {
	Reason FailReason
	// Version is the server version that failed it: only another version runs
	// it again ahead of the plan.
	Version string
}

// Attempt is one new run of a failed report.
type Attempt struct {
	Now time.Time
	// ExpiresAt is the new window of a report that was not committed.
	ExpiresAt time.Time
	// Version is the server version that runs it.
	Version string
	// Automatic: the server's own attempt, only when it is due. False: the
	// sensor sent the report again.
	Automatic bool
}

// FailedReport names a failed report and its organization.
type FailedReport struct {
	ID       shared.ID
	TenantID shared.ID
}
