package ingest

// Bug-bounty report uploads (docs/architecture/bounty-reports.md).

import (
	"context"
	"encoding/json"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// bountyModeFor is the BountyReportMode an ingest honours: the option only
// for a person's upload (no sensor, an upload receipt). A sensor, connector
// or CI report that sets it is ignored, so no producer can plant a
// person-owned finding.
func bountyModeFor(agt *sensor.Sensor, input Input) BountyReportMode {
	r := input.Options.Receipt
	if agt == nil || !agt.ID.IsZero() || r == nil || r.Kind != ingestreceipt.SourceUpload {
		return BountyReportsOff
	}
	return input.Options.BountyReports
}

// uploadedBountyReport returns the bug-bounty report object of a finding of
// a person's bounty_report upload, ok false otherwise. Without
// findings:triage (BountyReportsCore) the reward and the disclosure are left
// out: setting them is a triage decision, as on PUT /findings/{id}/bounty-report.
// The object stays source data in every case (the extension is kept).
func uploadedBountyReport(ctx context.Context, f *ctis.Finding) (vulnerability.BountyReport, bool) {
	mode := bountyModeOf(ctx)
	if mode == BountyReportsOff || f == nil {
		return vulnerability.BountyReport{}, false
	}
	raw, ok := f.Extensions.Get(ctis.OpenCTEMNamespace, vulnerability.FindingMetaBountyReport)
	if !ok || raw == nil {
		return vulnerability.BountyReport{}, false
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return vulnerability.BountyReport{}, false
	}
	var r vulnerability.BountyReport
	if err := json.Unmarshal(b, &r); err != nil || r.Intake == "" || r.Ref == "" {
		return vulnerability.BountyReport{}, false
	}
	if mode != BountyReportsFull {
		r.Reward, r.Disclosure = nil, nil
	}
	return r, true
}
