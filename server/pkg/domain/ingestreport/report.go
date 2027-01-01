// Package ingestreport is the domain of sensor protocol v2 results reports
// (RFC-026, docs/rfcs/RFC-026-sensor-results-ingest.md): a report a sensor
// names with its own UUID, sent as one or more self-describing segments and
// closed by a commit. Segments travel through the RFC-005 ingest_jobs queue;
// this package tracks the report they belong to.
package ingestreport

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// State is the report lifecycle state. The values are the wire values of the
// status resource.
type State = protov2.ReportState

// Errors.
var (
	ErrNotFound = shared.NewDomainError("NOT_FOUND", "ingest report not found", shared.ErrNotFound)
	// ErrExists: a report with this (tenant, sensor, report_id) exists.
	ErrExists = shared.NewDomainError("CONFLICT", "ingest report exists", shared.ErrConflict)
)

// SegmentOutcome is what processing one segment produced. It is stored per
// segment number, so a segment the worker retries overwrites its own entry
// instead of adding to the totals.
type SegmentOutcome struct {
	AcceptedAssets      int                 `json:"accepted_assets"`
	AcceptedFindings    int                 `json:"accepted_findings"`
	RejectedAssets      int                 `json:"rejected_assets"`
	RejectedFindings    int                 `json:"rejected_findings"`
	QuarantinedAssets   int                 `json:"quarantined_assets"`
	QuarantinedFindings int                 `json:"quarantined_findings"`
	Errors              []protov2.ItemError `json:"errors,omitempty"`
	ErrorsTruncated     bool                `json:"errors_truncated,omitempty"`
}

// Report is one v2 results report.
type Report struct {
	ID         shared.ID
	TenantID   shared.ID
	SensorID   shared.ID
	ReportID   string
	CommandID  *shared.ID
	ScanZoneID *shared.ID
	// CommandLeaseEpoch is the bound command's lease epoch when the report
	// was accepted (nil without a command, or for an older row): the worker
	// processes the report only while the sensor still holds the command
	// under it.
	CommandLeaseEpoch *int
	// LateCommandID and LateLeaseEpoch are the late provenance of a report
	// accepted after its run lost the lease (nil otherwise): the command and
	// lease epoch it was made under. Such a report has no CommandID: its
	// items are observations that never settle the command's current run.
	LateCommandID  *shared.ID
	LateLeaseEpoch *int
	State          State

	// Provenance stamped by the server.
	MediaType  string
	SensorType string
	UserAgent  string

	// HeaderDigest fingerprints the tool + metadata every segment repeats;
	// Header is that canonical JSON, read by the commit-time steps.
	HeaderDigest string
	Header       []byte
	ToolName     string

	ImplicitCommit   bool
	SegmentCount     *int
	SegmentsReceived int
	AssetsReceived   int
	FindingsReceived int
	CommittedAt      *time.Time
	// Integrity is how the committed report proved it is complete
	// (protov2.Integrity*); "" while uncommitted. ContentSHA256 is
	// protov2.ReportRoot over its segments.
	Integrity     string
	ContentSHA256 []byte

	Outcomes        map[int]SegmentOutcome
	TouchedAssetIDs []shared.ID
	AutoResolved    int
	AutoResolve     string

	// FailedAt is when the report first could not be saved; it stays when the
	// report runs again. nil: it never failed.
	FailedAt *time.Time

	ExpiresAt  time.Time
	ReceivedAt time.Time
	UpdatedAt  time.Time
}

// Committed reports whether the commit (explicit or implicit) was received.
func (r *Report) Committed() bool { return r.CommittedAt != nil }

// Expired reports whether an uncommitted report is past its expiry at now.
// The stored state may lag until the sweep runs; readers use this.
func (r *Report) Expired(now time.Time) bool {
	return r.State == protov2.StateExpired ||
		(r.State == protov2.StateReceiving && !r.Committed() && now.After(r.ExpiresAt))
}

// Status renders the report as the v2 status resource.
func (r *Report) Status(now time.Time) protov2.Status {
	st := protov2.Status{
		ReportID:     r.ReportID,
		State:        r.State,
		Segments:     protov2.SegmentCounts{Received: r.SegmentsReceived, Expected: r.SegmentCount},
		AutoResolved: r.AutoResolved,
		AutoResolve:  r.AutoResolve,
		Integrity:    r.Integrity,
		Errors:       []protov2.ItemError{},
		ReceivedAt:   r.ReceivedAt.UTC(),
		UpdatedAt:    r.UpdatedAt.UTC(),
	}
	if r.CommandID != nil {
		st.CommandID = r.CommandID.String()
	}
	if r.Expired(now) {
		st.State = protov2.StateExpired
	}
	// A committed report whose segments are still waiting reads "queued";
	// before the commit it reads "receiving" whatever the worker has done.
	seqs := make([]int, 0, len(r.Outcomes))
	for seq := range r.Outcomes {
		seqs = append(seqs, seq)
	}
	sort.Ints(seqs)
	for _, seq := range seqs {
		o := r.Outcomes[seq]
		st.Accepted.Assets += o.AcceptedAssets
		st.Accepted.Findings += o.AcceptedFindings
		st.Rejected.Assets += o.RejectedAssets
		st.Rejected.Findings += o.RejectedFindings
		st.Quarantined.Assets += o.QuarantinedAssets
		st.Quarantined.Findings += o.QuarantinedFindings
		if o.ErrorsTruncated {
			st.ErrorsTruncated = true
		}
		for _, e := range o.Errors {
			if len(st.Errors) >= protov2.MaxItemErrors {
				st.ErrorsTruncated = true
				break
			}
			s := seq
			e.Segment = &s
			st.Errors = append(st.Errors, e)
		}
	}
	return st
}

// Processed is how many distinct segments the worker finished.
func (r *Report) Processed() int { return len(r.Outcomes) }

// OutcomeKey is the JSON key a segment's outcome is stored under.
func OutcomeKey(seq int) string { return strconv.Itoa(seq) }

// ParseOutcomes decodes the stored outcome map's keys.
func ParseOutcomes(raw map[string]SegmentOutcome) (map[int]SegmentOutcome, error) {
	out := make(map[int]SegmentOutcome, len(raw))
	for k, v := range raw {
		n, err := strconv.Atoi(k)
		if err != nil {
			return nil, errors.New("ingest report: malformed segment outcome key")
		}
		out[n] = v
	}
	return out, nil
}

// Repository persists v2 reports. Every method that takes a tenant is scoped
// to it; the worker-side methods take the report's primary key, which only
// the server ever learns.
type Repository interface {
	// Create inserts r. A report with the same (tenant, sensor, report_id)
	// already existing is ErrExists.
	Create(ctx context.Context, r *Report) error

	// Get returns the report a sensor named, scoped to its tenant and sensor.
	Get(ctx context.Context, tenantID, sensorID shared.ID, reportID string) (*Report, error)

	// GetByID returns a report by primary key (worker side).
	GetByID(ctx context.Context, id shared.ID) (*Report, error)

	// CountOpen counts a sensor's uncommitted, unexpired reports.
	CountOpen(ctx context.Context, sensorID shared.ID, now time.Time) (int, error)

	// ReserveSegment counts a segment about to be queued, with its item
	// counts, and pushes the expiry out to expiresAt. It refuses (false) when
	// the report's totals would pass maxAssets or maxFindings; the check and
	// the increment are one statement, so parallel segments cannot overshoot.
	ReserveSegment(ctx context.Context, id shared.ID, assets, findings, maxAssets, maxFindings int, expiresAt time.Time) (bool, error)

	// ReleaseSegment undoes ReserveSegment for a segment that was not queued
	// after all (a concurrent request stored the same segment first).
	ReleaseSegment(ctx context.Context, id shared.ID, assets, findings int) error

	// Abandon marks an uncommitted report expired at the sensor's request.
	// False when it is committed or no longer receiving.
	Abandon(ctx context.Context, id shared.ID) (bool, error)

	// Commit closes the report with segmentCount segments. False when it was
	// already committed or is no longer receiving.
	Commit(ctx context.Context, id shared.ID, c CommitFacts, at time.Time) (bool, error)

	// RecordSegmentOutcome stores (or replaces) a segment's outcome and adds
	// the asset ids it touched.
	RecordSegmentOutcome(ctx context.Context, id shared.ID, seq int, o SegmentOutcome, touched []shared.ID) error

	// ClaimFinalize moves a committed report whose every segment has an
	// outcome to processing, exactly once. The report is returned when this
	// caller won the claim.
	ClaimFinalize(ctx context.Context, id shared.ID) (*Report, bool, error)

	// Finish records the final state and the auto-resolve outcome.
	Finish(ctx context.Context, id shared.ID, state State, autoResolved int, autoResolve string) error

	// MarkFailed marks a report failed after a segment or its commit
	// exhausted the worker's retries, or the worker refused it, and plans
	// when the server runs it again (Failure).
	MarkFailed(ctx context.Context, id shared.ID, f Failure) error

	// ListStranded lists at most limit unfinished reports that nothing works
	// on any more: no job of them waits or runs, a job is dead or the finish
	// was cut off, and nothing changed for idle.
	ListStranded(ctx context.Context, idle time.Duration, limit int) ([]FailedReport, error)

	// FailStranded marks a report failed like MarkFailed, only while it is
	// still stranded. It failed when it last changed, not when somebody
	// noticed: what is kept and run again counts from there. False when it is
	// not stranded (any more).
	FailStranded(ctx context.Context, rep FailedReport, idle time.Duration, f Failure) (bool, error)

	// RunAgain puts a failed report and its unfinished jobs back on the queue
	// in one step. False when it is not failed (any more), a job of it still
	// runs, or, for the server's own attempt, it is not due.
	RunAgain(ctx context.Context, rep FailedReport, a Attempt) (bool, error)

	// DueToRunAgain lists at most limit failed reports the server runs again
	// at now with this version, without those of the skipped organizations.
	DueToRunAgain(ctx context.Context, now time.Time, version string, skip []shared.ID, limit int) ([]FailedReport, error)

	// ExpireStale marks uncommitted reports past their expiry expired.
	ExpireStale(ctx context.Context, now time.Time) (int, error)
}

// StagingPurge is what one staging purge removed.
type StagingPurge struct {
	// PayloadsCleared are segment payloads of expired reports emptied.
	PayloadsCleared int
	// ReportsDeleted are failed and expired reports deleted (with their
	// jobs).
	ReportsDeleted int
	// JobsDeleted are finished jobs without a report deleted.
	JobsDeleted int
}

// CommitFacts is what a commit records on a report.
type CommitFacts struct {
	SegmentCount int
	Implicit     bool
	// Integrity is protov2.IntegritySingle, IntegrityManifest or
	// IntegrityDigestOnly.
	Integrity     string
	ContentSHA256 []byte
}
