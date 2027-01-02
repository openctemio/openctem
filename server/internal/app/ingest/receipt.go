package ingest

// Receipts: what each ingest and each coverage decision did to the tenant's
// findings (docs/rfcs/RFC-122-ingest-receipts.md). Every ingest is recorded
// on the receipt of the upload or run it belongs to; a coverage decision
// adds the findings it closed and what it left untouched. A receipt never
// decides anything: findings are closed only by the coverage rules
// (coverage_autoresolve.go) or by a source's own mitigation statement
// (source_resolve.go), never because a partial report left them out.

import (
	"context"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ReceiptRecorder writes receipt deltas (ingestreceipt.Repository).
type ReceiptRecorder interface {
	Record(ctx context.Context, d *ingestreceipt.Delta) (shared.ID, error)
}

// SetReceiptRecorder enables receipts.
func (s *Service) SetReceiptRecorder(r ReceiptRecorder) { s.receipts = r }

// coverageUntouchedRepo is implemented by the postgres finding repository.
type coverageUntouchedRepo interface {
	CoverageUntouched(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery, repo bool) (int, error)
}

// receiptSource is the receipt an ingest counts toward.
// reportID is the receiver's report id (never metadata.id).
func receiptSource(agt *sensor.Sensor, binding Binding, opts Options, reportID string) ingestreceipt.Source {
	if opts.Receipt != nil {
		return *opts.Receipt
	}
	if opts.ReleasedFromQuarantine {
		// A released item is what the sensor sent: it counts under its
		// sensor, never under a connector (its trusted binding is only how
		// the platform applies it).
		sensorID := shared.ID{}
		if agt != nil {
			sensorID = agt.ID
		}
		if reportID == "" {
			reportID = shared.NewID().String()
		}
		return ingestreceipt.Source{Kind: ingestreceipt.SourceSensor, Ref: ingestreceipt.ReportRef(sensorID, reportID)}
	}
	switch binding.Kind {
	case BindingCommand:
		if binding.CommandID != nil {
			id := *binding.CommandID
			return ingestreceipt.Source{Kind: ingestreceipt.SourceCommand, CommandID: &id}
		}
	case BindingCIRun:
		if binding.CIRunID != nil {
			return ingestreceipt.Source{Kind: ingestreceipt.SourceCIRun, Ref: binding.CIRunID.String()}
		}
	case BindingTrusted, BindingEdge:
		ref := opts.SourceRun
		if ref == "" {
			ref = reportID
		}
		if ref == "" || len(ref) > 128 {
			ref = ingestreceipt.ReportRef(shared.ID{}, ref)
		}
		return ingestreceipt.Source{Kind: ingestreceipt.SourceConnector, Ref: ref}
	}
	sensorID := shared.ID{}
	if agt != nil {
		sensorID = agt.ID
	}
	if reportID == "" {
		// A report without an id is its own receipt.
		reportID = shared.NewID().String()
	}
	return ingestreceipt.Source{Kind: ingestreceipt.SourceSensor, Ref: ingestreceipt.ReportRef(sensorID, reportID)}
}

// receiptInstance is the sender of an ingest: the upload, the CI
// repository, the connector source, or the sensor.
func receiptInstance(agt *sensor.Sensor, binding Binding, opts Options, report *ctis.Report) ingestreceipt.Instance {
	if opts.Receipt != nil && opts.Receipt.Kind == ingestreceipt.SourceUpload {
		return ingestreceipt.Instance{Kind: ingestreceipt.InstanceImport, ID: ingestreceipt.InstanceImport}
	}
	if opts.ReleasedFromQuarantine && agt != nil && !agt.ID.IsZero() {
		return ingestreceipt.Instance{Kind: ingestreceipt.InstanceSensor, ID: agt.ID.String(), Name: opts.SenderName}
	}
	switch binding.Kind {
	case BindingCIRun:
		if len(binding.Targets) > 0 && binding.Targets[0] != "" {
			return ingestreceipt.Instance{Kind: ingestreceipt.InstanceCI, ID: binding.Targets[0], Name: binding.Targets[0]}
		}
		return ingestreceipt.Instance{}
	case BindingEdge:
		// The link is the sender: its source records are its own, kept
		// apart from every scanner's (the tool names the adapter).
		if opts.SourceName == "" {
			return ingestreceipt.Instance{}
		}
		return ingestreceipt.Instance{Kind: ingestreceipt.InstanceConnector, ID: opts.SourceName, Name: opts.SenderName}
	case BindingTrusted:
		name := opts.SourceName
		if name == "" && report != nil && report.Tool != nil {
			name = report.Tool.Name
		}
		if name == "" {
			return ingestreceipt.Instance{}
		}
		return ingestreceipt.Instance{Kind: ingestreceipt.InstanceConnector, ID: name, Name: name}
	}
	if agt != nil && !agt.ID.IsZero() {
		return ingestreceipt.Instance{Kind: ingestreceipt.InstanceSensor, ID: agt.ID.String()}
	}
	return ingestreceipt.Instance{}
}

// receiptVantage is how the receipt finds out where the report was made. A
// late report and one released from quarantine say nothing: the command may
// have gone to another sensor, and the sensor may have been moved, since.
func receiptVantage(binding Binding, opts Options) ingestreceipt.Vantage {
	if opts.Receipt != nil || opts.ReleasedFromQuarantine {
		return ingestreceipt.VantageUnknown
	}
	switch binding.Kind {
	case BindingEdge:
		return ingestreceipt.VantageOutside
	case BindingCommand, BindingUnsolicited:
		return ingestreceipt.VantageSensor
	}
	return ingestreceipt.VantageUnknown
}

// recordReceipt adds what this ingest did to its receipt. The findings are
// already stored, so a failure is logged, counted and flagged on the output
// (ReceiptFailed): the ingest stands, but a command-bound segment is retried
// (IngestV2Segment), because its receipt decides what the run did not report.
func (s *Service) recordReceipt(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, binding Binding,
	opts Options, report *ctis.Report, output *Output) {
	if s.receipts == nil || output == nil {
		return
	}
	d := &ingestreceipt.Delta{
		TenantID:        tenantID,
		Source:          receiptSource(agt, binding, opts, reportIDOf(ctx)),
		Instance:        receiptInstance(agt, binding, opts, report),
		Vantage:         receiptVantage(binding, opts),
		Reports:         1,
		AssetsCreated:   output.AssetsCreated,
		AssetsUpdated:   output.AssetsUpdated,
		AddressesOnName: output.AddressesOnName,
		Failed:          len(output.FailedFindings),
		Suppressed:      output.FindingsSuppressed,
		Released:        opts.ReleasedFromQuarantine,
		Created:         output.CreatedIDs,
		Reopened:        output.ReopenedIDs,
		StillDetected:   sightedNotFailed(output),
		Decided:         output.Decided,
		Items:           output.Items,
		At:              time.Now(),
	}
	d.Outcomes = output.Outcomes
	if report != nil {
		// What the producer sent, before any filter; a caller that built
		// the output itself falls back to the findings left.
		d.Received = max(output.FindingsReceived, len(report.Findings))
		if opts.ReleasedFromQuarantine {
			d.ReleasedFindings = len(report.Findings)
		}
		if report.Tool != nil {
			d.Tool = report.Tool.Name
			d.ToolVersion = report.Tool.Version
		}
	}
	// Skipped counts the findings not stored for a reason (scope,
	// exclusion, invalid); the ones that failed to store are Failed.
	d.Skipped = max(output.FindingsSkipped-d.Failed, 0)
	if output.SourceResolveMode == SourceResolveEnforce {
		d.Closed = output.SourceResolveIDs
	}
	for _, ff := range output.FailedFindings {
		if len(d.Errors) >= ingestreceipt.MaxErrors {
			break
		}
		d.Errors = append(d.Errors, ingestreceipt.ErrorEntry{Index: opts.sentPlace(ff.Index), Code: ingestreceipt.ErrorStoreFailed})
	}
	// A finding of a tool that reported a type it does not declare is
	// ingested and flagged (contract_mismatch.go).
	if report != nil && len(output.ContractMismatchTypes) > 0 {
		for i := range report.Findings {
			if len(d.Errors) >= ingestreceipt.MaxErrors {
				break
			}
			if output.ContractMismatchRefs[report.Findings[i].AssetRef] {
				d.Errors = append(d.Errors, ingestreceipt.ErrorEntry{Index: opts.sentPlace(output.sentIndex(i)), Code: ingestreceipt.ErrorContractMismatch})
			}
		}
	}
	id, err := s.receipts.Record(ctx, d)
	if err != nil {
		output.ReceiptFailed = true
		metrics.IngestReceiptWriteFailures.WithLabelValues("ingest").Inc()
		s.logger.Warn("ingest receipt not recorded", "tenant_id", tenantID.String(),
			"source_kind", string(d.Source.Kind), "error", logger.SanitizeError(err))
		return
	}
	output.ReceiptID = id.String()
}

// recordCoverageReceipt adds a coverage decision of a command to its
// receipt: the findings it closed and the open findings of the covered
// scope it left untouched. Only an eligible decision (a covered scan of an
// explicit scope) is recorded; anything else proved no coverage.
func (s *Service) recordCoverageReceipt(ctx context.Context, tenantID, commandID shared.ID, q ingestreport.CoverageQuery,
	out CoverageOutcome, repo bool) {
	if s.receipts == nil || out.Reason != coverageEligible {
		return
	}
	note := "resolved"
	switch {
	case out.Held:
		note = "held"
	case out.Mode == CoverageAutoResolveDryRun:
		note = "dry_run"
	case len(out.Proposed) > 0:
		// The closing mode or the tier rule sent findings to a person.
		note = "review"
	}
	cmd := commandID
	d := &ingestreceipt.Delta{
		TenantID:     tenantID,
		Source:       ingestreceipt.Source{Kind: ingestreceipt.SourceCommand, CommandID: &cmd},
		Tool:         q.ToolName,
		Closed:       out.Resolved,
		Coverage:     ingestreceipt.CoverageFull,
		CoverageNote: note,
		At:           time.Now(),
	}
	if ur, ok := s.findingRepo.(coverageUntouchedRepo); ok {
		n, err := ur.CoverageUntouched(ctx, tenantID, q, repo)
		if err != nil {
			s.logger.Warn("coverage receipt: untouched count failed", "command_id", commandID.String(), "error", logger.SanitizeError(err))
		} else {
			d.Untouched = &n
		}
	}
	if _, err := s.receipts.Record(ctx, d); err != nil {
		metrics.IngestReceiptWriteFailures.WithLabelValues("coverage").Inc()
		s.logger.Warn("coverage receipt not recorded", "tenant_id", tenantID.String(),
			"command_id", commandID.String(), "error", logger.SanitizeError(err))
	}
}

// sightedNotFailed is the reported fingerprints less the ones that failed to
// store: a finding counts once on its receipt, as failed, even when a row
// with its key exists (the absence decision still reads every reported
// fingerprint from the output).
func sightedNotFailed(output *Output) []string {
	if len(output.FailedFindings) == 0 {
		return output.SightedFingerprints
	}
	failed := make(map[string]struct{}, len(output.FailedFindings))
	for _, ff := range output.FailedFindings {
		failed[ff.Fingerprint] = struct{}{}
	}
	out := make([]string, 0, len(output.SightedFingerprints))
	for _, fp := range output.SightedFingerprints {
		if _, ok := failed[fp]; !ok {
			out = append(out, fp)
		}
	}
	return out
}
