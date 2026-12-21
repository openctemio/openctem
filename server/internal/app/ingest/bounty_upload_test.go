package ingest

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func bountyFinding() *ctis.Finding {
	return &ctis.Finding{Extensions: ctis.Extensions{ctis.OpenCTEMNamespace: {"bounty_report": map[string]any{
		"intake": "import", "ref": "R-1", "researcher": "hunter",
		"reward":     map[string]any{"amount": "500", "currency": "USD", "status": "paid"},
		"disclosure": map[string]any{"state": "private"},
	}}}}
}

func TestUploadedBountyReport(t *testing.T) {
	ctx := context.Background()
	if _, ok := uploadedBountyReport(ctx, bountyFinding()); ok {
		t.Fatal("mode off must not file a bug_bounty finding")
	}
	full, ok := uploadedBountyReport(withBountyMode(ctx, BountyReportsFull), bountyFinding())
	if !ok || full.Ref != "R-1" || full.Reward == nil || full.Disclosure == nil {
		t.Fatalf("full mode keeps the whole object, got %+v ok=%v", full, ok)
	}
	core, ok := uploadedBountyReport(withBountyMode(ctx, BountyReportsCore), bountyFinding())
	if !ok || core.Reward != nil || core.Disclosure != nil || core.Researcher != "hunter" {
		t.Fatalf("core mode drops reward and disclosure (needs findings:triage), got %+v", core)
	}
	if _, ok := uploadedBountyReport(withBountyMode(ctx, BountyReportsFull), &ctis.Finding{}); ok {
		t.Fatal("a finding without the object stays as it is")
	}
	noRef := bountyFinding()
	delete(noRef.Extensions[ctis.OpenCTEMNamespace]["bounty_report"].(map[string]any), "ref")
	if _, ok := uploadedBountyReport(withBountyMode(ctx, BountyReportsFull), noRef); ok {
		t.Fatal("an object without its ref is not a report")
	}
}

// Only a person's upload honours the option: a sensor's or a CI run's report
// that sets it cannot plant a person-owned finding.
func TestBountyModeForOnlyUploads(t *testing.T) {
	upload := Input{Options: Options{BountyReports: BountyReportsFull,
		Receipt: &ingestreceipt.Source{Kind: ingestreceipt.SourceUpload, Ref: "x"}}}
	if got := bountyModeFor(&sensor.Sensor{}, upload); got != BountyReportsFull {
		t.Fatalf("upload: got %v", got)
	}
	if got := bountyModeFor(&sensor.Sensor{ID: shared.NewID()}, upload); got != BountyReportsOff {
		t.Fatalf("a sensor's report: got %v", got)
	}
	noReceipt := upload
	noReceipt.Options.Receipt = nil
	if got := bountyModeFor(&sensor.Sensor{}, noReceipt); got != BountyReportsOff {
		t.Fatalf("no receipt: got %v", got)
	}
	other := upload
	other.Options.Receipt = &ingestreceipt.Source{Kind: "ci_run", Ref: "x"}
	if got := bountyModeFor(&sensor.Sensor{}, other); got != BountyReportsOff {
		t.Fatalf("a CI run: got %v", got)
	}
}

// A bounty_report upload files bug_bounty findings with the report object;
// the same document without the upload mode stays external.
func TestBuildFinding_BountyUpload(t *testing.T) {
	p := NewFindingProcessor(&stubFindingRepository{}, nil, stubAssetRepoGetByID{}, logger.NewNop())
	assetID := shared.NewID()
	cf := bountyFinding()
	cf.ID, cf.Type, cf.Title, cf.Severity = "f1", ctis.FindingTypeVulnerability, "Stored XSS", ctis.SeverityHigh
	report := &ctis.Report{Tool: &ctis.Tool{Name: "bounty_report"}, Findings: []ctis.Finding{*cf}}
	fp, base := generateFindingFingerprint(assetID, cf, report.Tool)

	f, err := p.buildFinding(withBountyMode(context.Background(), BountyReportsCore), shared.NewID(), assetID, nil,
		shared.ID{}, report, cf, fp, base, nil)
	require.NoError(t, err)
	assert.Equal(t, vulnerability.FindingSourceBugBounty, f.Source())
	br := f.BountyReport()
	require.NotNil(t, br)
	assert.Equal(t, "R-1", br.Ref)
	assert.Nil(t, br.Reward, "no reward without findings:triage")

	plain, err := p.buildFinding(context.Background(), shared.NewID(), assetID, nil, shared.ID{}, report, cf, fp, base, nil)
	require.NoError(t, err)
	assert.Equal(t, vulnerability.FindingSourceExternal, plain.Source())
	assert.Nil(t, plain.BountyReport())
}
