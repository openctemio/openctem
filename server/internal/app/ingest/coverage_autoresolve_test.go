package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

func coverageHeader(t *testing.T, tool string, md ctis.ReportMetadata) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(V2Header{Tool: &ctis.Tool{Name: tool}, Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// completedRun is a completed scan command with one completed nuclei report
// that touched one asset.
func completedRun(t *testing.T, sensorID, assetID shared.ID) *ingestreport.CommandCoverage {
	return &ingestreport.CommandCoverage{
		CommandType: "scan", CommandStatus: "completed", Result: json.RawMessage(`{"exit_code":0}`),
		ProfileID: "p-1",
		Reports: []ingestreport.CoverageReport{{Integrity: protov2.IntegritySingle,
			ReportID: "r-1", SensorID: sensorID, State: protov2.StateCompleted, ToolName: "nuclei",
			Header:          coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "full"}),
			SegmentOutcomes: map[string]ingestreport.SegmentOutcome{"0": {AcceptedFindings: 3}},
			TouchedAssetIDs: []shared.ID{assetID},
		}},
	}
}

func TestDecideCoverage(t *testing.T) {
	sensorID, assetID := shared.NewID(), shared.NewID()
	five := 5
	cases := []struct {
		name   string
		mutate func(*ingestreport.CommandCoverage)
		want   string
	}{
		{"completed full run", func(*ingestreport.CommandCoverage) {}, coverageEligible},
		{"a report that failed and ran again later", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].RanAgain = true
		}, coverageReportRanAgain},
		{"one report of two ran again later", func(c *ingestreport.CommandCoverage) {
			c.Reports = append(c.Reports, c.Reports[0])
			c.Reports[1].RanAgain = true
		}, coverageReportRanAgain},
		{"the coverage type is a closed enum: Full is not full", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "Full"})
		}, coveragePartial},
		// An older sensor sends no coverage_type. Absent is not full (CTIS
		// spec 4.5): such a run closes nothing.
		{"coverage not declared", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{})
		}, coverageUndeclared},
		{"no header at all", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = nil
		}, coverageUndeclared},
		{"one of two reports undeclared", func(c *ingestreport.CommandCoverage) {
			second := c.Reports[0]
			second.ReportID = "r-2"
			second.Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{})
			c.Reports = append(c.Reports, second)
		}, coverageUndeclared},
		{"not a scan command", func(c *ingestreport.CommandCoverage) { c.CommandType = "validate" }, coverageNotScanCommand},
		{"a Tenable.sc scan through the connector", func(c *ingestreport.CommandCoverage) {
			c.CommandType = "connector_scan"
			c.Reports[0].ToolName = "tenable_sc"
			c.Reports[0].Header = coverageHeader(t, "tenable_sc", ctis.ReportMetadata{CoverageType: "full"})
		}, coverageEligible},
		{"a connector pull never resolves by absence", func(c *ingestreport.CommandCoverage) {
			c.CommandType = "connector_sync"
		}, coverageNotScanCommand},
		{"a connector scan that did not finish", func(c *ingestreport.CommandCoverage) {
			c.CommandType = "connector_scan"
			c.Reports[0].Header = coverageHeader(t, "tenable_sc", ctis.ReportMetadata{CoverageType: "partial"})
		}, coveragePartial},
		{"command failed", func(c *ingestreport.CommandCoverage) { c.CommandStatus = "failed" }, coverageCommandNotCompleted},
		{"command canceled", func(c *ingestreport.CommandCoverage) { c.CommandStatus = "canceled" }, coverageCommandNotCompleted},
		{"command expired", func(c *ingestreport.CommandCoverage) { c.CommandStatus = "expired" }, coverageCommandNotCompleted},
		{"command still running", func(c *ingestreport.CommandCoverage) { c.CommandStatus = "running" }, coverageCommandNotCompleted},
		{"scanner exited non-zero", func(c *ingestreport.CommandCoverage) {
			b, _ := json.Marshal(map[string]any{"exit_code": five})
			c.Result = b
		}, coverageNonZeroExit},
		// A host the sensor gave up, could not reach or refused is not read as
		// "no findings" (RFC-074), even with coverage_type "full" and the host
		// touched: such a run closes nothing.
		{"coverage gaps", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps":[{"host":"app.example.test","reason":"breaker_open"}],"coverage_gaps_total":1}}`)
		}, coverageUncoveredTargets},
		// A rechecked host stays a gap whatever the recheck saw: one that
		// resets every request, or even one that answered the recheck, was
		// not scanned, so its findings are never closed.
		{"coverage gap rechecked: http reset, expired certificate", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps":[{"host":"app.example.test:443","reason":"breaker_open","cause":"http_reset","cert":"expired"}],"coverage_gaps_total":1}}`)
		}, coverageUncoveredTargets},
		{"coverage gap rechecked: answered", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps":[{"host":"app.example.test:443","reason":"breaker_open","cause":"answered"}],"coverage_gaps_total":1}}`)
		}, coverageUncoveredTargets},
		{"coverage gaps counted only", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps_total":3}}`)
		}, coverageUncoveredTargets},
		{"coverage gaps listed only", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"metadata":{"coverage_gaps":[{"host":"app.example.test","reason":"blocked"}]}}`)
		}, coverageUncoveredTargets},
		{"unreached targets", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"unreached_targets":[{"target":"api.example.test","reason":"timeout"}],"unreached_targets_total":1}}`)
		}, coverageUncoveredTargets},
		{"refused targets", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"refused_targets_total":2}}`)
		}, coverageUncoveredTargets},
		{"metadata in an unexpected shape", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps_total":"many"}}`)
		}, coverageUncoveredTargets},
		{"zero counts and empty lists", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps":[],"coverage_gaps_total":0,"unreached_targets_total":0,"refused_targets":[]}}`)
		}, coverageEligible},
		// A result cut short (deadline, disk, cap) never closes what it does
		// not report, even when its reports declare full coverage.
		{"truncated result, metadata flag", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"truncated":true}}`)
		}, coverageTruncated},
		{"truncated result, top-level flag", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"truncated":true}`)
		}, coverageTruncated},
		{"truncated false is complete", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"truncated":false}}`)
		}, coverageEligible},
		{"no report filed", func(c *ingestreport.CommandCoverage) { c.Reports = nil }, coverageNoReports},
		{"report still processing", func(c *ingestreport.CommandCoverage) { c.Reports[0].State = protov2.StateProcessing }, coverageReportsPending},
		{"report failed", func(c *ingestreport.CommandCoverage) { c.Reports[0].State = protov2.StateFailed }, coverageReportNotCompleted},
		{"report expired", func(c *ingestreport.CommandCoverage) { c.Reports[0].State = protov2.StateExpired }, coverageReportNotCompleted},
		{"rejected findings", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].SegmentOutcomes["1"] = ingestreport.SegmentOutcome{RejectedFindings: 1}
		}, coverageRejectedItems},
		{"quarantined assets", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].SegmentOutcomes["1"] = ingestreport.SegmentOutcome{QuarantinedAssets: 1}
		}, coverageRejectedItems},
		{"partial coverage", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "partial"})
		}, coveragePartial},
		{"incremental coverage", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "incremental"})
		}, coveragePartial},
		{"repository scan keeps its own path", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "main", IsDefaultBranch: true}})
		}, coverageRepositoryScan},
		{"two tools in one run", func(c *ingestreport.CommandCoverage) {
			second := c.Reports[0]
			second.ReportID, second.ToolName = "r-2", "trivy"
			c.Reports = append(c.Reports, second)
		}, coverageToolMismatch},
		{"reserved tool name", func(c *ingestreport.CommandCoverage) { c.Reports[0].ToolName = "pentest" }, coverageReservedTool},
		// A network run that found nothing touches no asset: the evaluator
		// takes the covered assets from the command's targets.
		{"nothing touched: decided by the evaluator", func(c *ingestreport.CommandCoverage) { c.Reports[0].TouchedAssetIDs = nil }, coverageEligible},
		{"partial run without per-target outcomes", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "partial"})
		}, coveragePartial},
		{"partial run with per-target outcomes", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "partial"})
			c.Result = json.RawMessage(`{"exit_code":0,"target_outcomes":[{"target":"a.example.com","state":"done"}],"metadata":{"coverage_gaps":[{"host":"b.example.com","reason":"breaker_open"}],"coverage_gaps_total":1}}`)
		}, coverageEligible},
		{"partial run that does not say what it left out", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "partial"})
			c.Result = json.RawMessage(`{"exit_code":0,"target_outcomes":[{"target":"a.example.com","state":"done"}]}`)
		}, coveragePartial},
		{"incremental run with per-target outcomes", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "nuclei", ctis.ReportMetadata{CoverageType: "incremental"})
			c.Result = json.RawMessage(`{"exit_code":0,"target_outcomes":[{"target":"a.example.com","state":"done"}]}`)
		}, coveragePartial},
		{"gaps without per-target outcomes", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":0,"metadata":{"coverage_gaps":[{"host":"b.example.com","reason":"blocked"}],"coverage_gaps_total":1}}`)
		}, coverageUncoveredTargets},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := completedRun(t, sensorID, assetID)
			tc.mutate(c)
			if got := decideCoverage(c).reason; got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}

	d := decideCoverage(completedRun(t, sensorID, assetID))
	if d.query.ToolName != "nuclei" || d.query.ProfileID != "p-1" || len(d.query.AssetIDs) != 1 ||
		d.query.AssetIDs[0] != assetID || len(d.query.SeenScanIDs) != 1 || d.query.SeenScanIDs[0] != "r-1" {
		t.Fatalf("query = %+v", d.query)
	}
}

func TestParseCoverageAutoResolveMode(t *testing.T) {
	for in, want := range map[string]CoverageAutoResolveMode{
		"": CoverageAutoResolveDryRun, "dry_run": CoverageAutoResolveDryRun, "garbage": CoverageAutoResolveDryRun,
		"off": CoverageAutoResolveOff, " OFF ": CoverageAutoResolveOff, "enforce": CoverageAutoResolveEnforce,
	} {
		if got := ParseCoverageAutoResolveMode(in); got != want {
			t.Errorf("ParseCoverageAutoResolveMode(%q) = %q, want %q", in, got, want)
		}
	}
}

// coverageFindingRepo is a finding repository with only the coverage queries;
// any other call panics via the nil embedded interface.
type coverageFindingRepo struct {
	vulnerability.FindingRepository
	cov   *ingestreport.CommandCoverage
	tiers map[shared.ID]vulnerability.RiskTier // absent: standard
	// unknown ids the tenant-scoped tier read does not return (another
	// tenant's finding, or deleted).
	unknown  map[shared.ID]bool
	stale    []shared.ID
	open     int
	query    ingestreport.CoverageQuery
	resolved []shared.ID
	staleErr error
	// candidates is what CoverageCandidateAssets returns; the call's
	// arguments are recorded.
	candidates       []shared.ID
	candidateTool    string
	candidateTargets []string
}

func (r *coverageFindingRepo) CommandCoverage(context.Context, shared.ID, shared.ID) (*ingestreport.CommandCoverage, error) {
	return r.cov, nil
}

func (r *coverageFindingRepo) CoverageStaleFindings(_ context.Context, _ shared.ID, q ingestreport.CoverageQuery) ([]shared.ID, int, error) {
	r.query = q
	return r.stale, r.open, r.staleErr
}

func (r *coverageFindingRepo) CoverageCandidateAssets(_ context.Context, _ shared.ID, tool string, targets []string) ([]shared.ID, error) {
	r.candidateTool, r.candidateTargets = tool, targets
	return r.candidates, nil
}

func (r *coverageFindingRepo) ResolveCoverageStale(_ context.Context, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	r.resolved = append(r.resolved, ids...)
	return ids, nil
}

// coverageAssetRepo serves GetByID for the assets a coverage test knows.
type coverageAssetRepo struct {
	asset.Repository
	byID map[shared.ID]*asset.Asset
}

func (r *coverageAssetRepo) GetByID(_ context.Context, _ shared.ID, id shared.ID) (*asset.Asset, error) {
	if a, ok := r.byID[id]; ok {
		return a, nil
	}
	return nil, shared.ErrNotFound
}

// coverageCommands serves the one command a coverage test evaluates.
type coverageCommands struct{ cmd *command.Command }

func (c coverageCommands) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*command.Command, error) {
	return c.cmd, nil
}

// coverageService is a service whose one run is a nuclei scan of
// a.example.com that touched the asset a.example.com (covered by the
// command). touched adds more touched assets by name.
func coverageService(t *testing.T, mode CoverageAutoResolveMode, declared []string, touched ...string) (*Service, *coverageFindingRepo) {
	t.Helper()
	tid, sensorID := shared.NewID(), shared.NewID()
	assets := &coverageAssetRepo{byID: map[shared.ID]*asset.Asset{}}
	names := append([]string{"a.example.com"}, touched...)
	ids := make([]shared.ID, 0, len(names))
	for _, name := range names {
		a, err := asset.NewAssetWithTenant(tid, name, asset.AssetTypeDomain, asset.CriticalityMedium)
		if err != nil {
			t.Fatal(err)
		}
		assets.byID[a.ID()] = a
		ids = append(ids, a.ID())
	}
	cov := completedRun(t, sensorID, ids[0])
	cov.Reports[0].TouchedAssetIDs = ids
	repo := &coverageFindingRepo{cov: cov, stale: []shared.ID{shared.NewID()}, open: 4}
	sensors := &sensorRowRepo{rows: map[shared.ID]*sensor.Sensor{
		sensorID: {ID: sensorID, TenantID: &tid, Reported: sensor.ReportOf(declared...)},
	}}
	svc := &Service{logger: logger.NewNop(), findingRepo: repo, sensorRepo: sensors, assetRepo: assets}
	svc.SetCommandReader(coverageCommands{cmd: &command.Command{
		ID: shared.NewID(), TenantID: tid, Type: command.CommandTypeScan,
		Payload: json.RawMessage(`{"scanner":"nuclei","targets":["a.example.com"]}`),
	}})
	svc.SetCoverageAutoResolve(mode, DefaultBlindingGuard())
	svc.SetClosureSettings(fixedClosure{Mode: tenant.ClosingModeAuto})
	return svc, repo
}

// A report may name any existing asset of its tenant; only the assets its
// command was sent to scan count as covered (RFC-040 §5.3). A hostile sensor
// that names another asset must not close that asset's findings.
func TestEvaluateCommandCoverage_OnlyCommandCoveredAssets(t *testing.T) {
	t.Run("an asset outside the command is left out of the candidate query", func(t *testing.T) {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"}, "victim.example.org")
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if out.Reason != coverageEligible {
			t.Fatalf("outcome = %+v", out)
		}
		if len(repo.query.AssetIDs) != 1 || repo.query.AssetIDs[0] != repo.cov.Reports[0].TouchedAssetIDs[0] {
			t.Fatalf("candidate assets = %v, want only the covered one", repo.query.AssetIDs)
		}
	})
	t.Run("a report that touched only uncovered assets closes nothing", func(t *testing.T) {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"}, "victim.example.org")
		repo.cov.Reports[0].TouchedAssetIDs = repo.cov.Reports[0].TouchedAssetIDs[1:]
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if out.Reason != coverageNoCoveredAssets || len(repo.resolved) != 0 || repo.query.ToolName != "" {
			t.Fatalf("outcome = %+v, resolved %v, query %+v", out, repo.resolved, repo.query)
		}
	})
}

// The default is a dry run: the would-be resolution is reported, nothing is
// changed.
func TestEvaluateCommandCoverage_DryRunChangesNothing(t *testing.T) {
	svc, repo := coverageService(t, "", []string{"nuclei"})
	out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
	if out.Mode != CoverageAutoResolveDryRun || out.Reason != coverageEligible {
		t.Fatalf("outcome = %+v", out)
	}
	if len(out.WouldResolve) != 1 || len(out.Resolved) != 0 || len(repo.resolved) != 0 {
		t.Fatalf("dry run must not resolve: outcome %+v, repo resolved %v", out, repo.resolved)
	}
	if repo.query.ToolName != "nuclei" || repo.query.ProfileID != "p-1" {
		t.Fatalf("candidate query = %+v", repo.query)
	}
}

// A judge that cannot read its data closes nothing and says so as an error;
// a receipt that is not complete is an ordinary state.
func TestEvaluateCommandCoverage_AFailedQueryIsAnError(t *testing.T) {
	for name, c := range map[string]struct {
		err           error
		level, reason string
	}{
		"query failed":       {errors.New("column does not exist"), "ERROR", coverageError},
		"receipt incomplete": {ingestreport.ErrReceiptIncomplete, "WARN", coverageReceiptIncomplete},
	} {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"})
		var buf bytes.Buffer
		svc.logger = logger.New(logger.Config{Level: "info", Format: "json", Output: &buf})
		repo.staleErr = c.err
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if out.Reason != c.reason || len(repo.resolved) != 0 {
			t.Errorf("%s: reason %q, resolved %v", name, out.Reason, repo.resolved)
		}
		if !strings.Contains(buf.String(), `"level":"`+c.level+`"`) || !strings.Contains(buf.String(), "candidate query failed") {
			t.Errorf("%s: want an %s line, got %s", name, c.level, buf.String())
		}
	}
}

func TestEvaluateCommandCoverage_EnforceResolves(t *testing.T) {
	svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"})
	out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
	if len(out.Resolved) != 1 || len(repo.resolved) != 1 {
		t.Fatalf("enforce must resolve the stale finding: %+v", out)
	}
}

func TestEvaluateCommandCoverage_Refusals(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		svc, repo := coverageService(t, CoverageAutoResolveOff, []string{"nuclei"})
		svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if repo.query.ToolName != "" || len(repo.resolved) != 0 {
			t.Fatal("off must not even look for candidates")
		}
	})
	t.Run("sensor never declared the tool", func(t *testing.T) {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"trivy"})
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if out.Reason != coverageToolMismatch || len(repo.resolved) != 0 {
			t.Fatalf("outcome = %+v, resolved %v", out, repo.resolved)
		}
	})
	t.Run("failed command", func(t *testing.T) {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"})
		repo.cov.CommandStatus = "failed"
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if out.Reason != coverageCommandNotCompleted || len(repo.resolved) != 0 {
			t.Fatalf("outcome = %+v, resolved %v", out, repo.resolved)
		}
	})
	t.Run("blinding guard holds a mass close", func(t *testing.T) {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"})
		repo.stale = make([]shared.ID, 150)
		for i := range repo.stale {
			repo.stale[i] = shared.NewID()
		}
		repo.open = 160
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if !out.Held || len(repo.resolved) != 0 {
			t.Fatalf("150 of 160 must be held: %+v", out)
		}
	})
}

// A repository run closes default-branch findings only on proof that it ran
// cleanly and covered the whole default branch (research 18 F3).
func TestDecideRepoCoverage(t *testing.T) {
	sensorID, assetID := shared.NewID(), shared.NewID()
	mainFull := ctis.ReportMetadata{CoverageType: "full", Branch: &ctis.BranchInfo{Name: "main", IsDefaultBranch: true}}
	repoRun := func() *ingestreport.CommandCoverage {
		c := completedRun(t, sensorID, assetID)
		c.Reports[0].ToolName = "semgrep"
		c.Reports[0].Header = coverageHeader(t, "semgrep", mainFull)
		return c
	}
	cases := []struct {
		name   string
		mutate func(*ingestreport.CommandCoverage)
		want   string
	}{
		{"clean full default-branch run", func(*ingestreport.CommandCoverage) {}, coverageEligible},
		{"scanner exited non-zero (semgrep found errors)", func(c *ingestreport.CommandCoverage) {
			c.Result = json.RawMessage(`{"exit_code":2}`)
		}, coverageNonZeroExit},
		{"command still running", func(c *ingestreport.CommandCoverage) { c.CommandStatus = "running" }, coverageCommandNotCompleted},
		{"scanner errors in the report", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].SegmentOutcomes["1"] = ingestreport.SegmentOutcome{Errors: []protov2.ItemError{{Code: "x"}}}
		}, coverageRejectedItems},
		{"coverage type missing is not full", func(c *ingestreport.CommandCoverage) {
			md := mainFull
			md.CoverageType = ""
			c.Reports[0].Header = coverageHeader(t, "semgrep", md)
		}, coverageUndeclared},
		{"incremental", func(c *ingestreport.CommandCoverage) {
			md := mainFull
			md.CoverageType = "incremental"
			c.Reports[0].Header = coverageHeader(t, "semgrep", md)
		}, coveragePartial},
		{"feature branch", func(c *ingestreport.CommandCoverage) {
			md := mainFull
			md.Branch = &ctis.BranchInfo{Name: "feat/x"}
			c.Reports[0].Header = coverageHeader(t, "semgrep", md)
		}, coverageNotDefaultBranch},
		{"two branches in one run", func(c *ingestreport.CommandCoverage) {
			md := mainFull
			md.Branch = &ctis.BranchInfo{Name: "develop", IsDefaultBranch: true}
			second := c.Reports[0]
			second.Header = coverageHeader(t, "semgrep", md)
			c.Reports = append(c.Reports, second)
		}, coverageNotDefaultBranch},
		{"no branch: not a repository run", func(c *ingestreport.CommandCoverage) {
			c.Reports[0].Header = coverageHeader(t, "semgrep", ctis.ReportMetadata{CoverageType: "full"})
		}, coverageNotRepositoryScan},
		{"reserved tool", func(c *ingestreport.CommandCoverage) { c.Reports[0].ToolName = "manual" }, coverageReservedTool},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := repoRun()
			tc.mutate(c)
			if got := decideRepoCoverage(c).reason; got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}
	if got := decideRepoCoverage(repoRun()).query.Branch; got != "main" {
		t.Fatalf("the run closes findings of branch %q, want main", got)
	}
	// The non-repository decision hands such a run over.
	if got := decideCoverage(repoRun()).reason; got != coverageRepositoryScan {
		t.Fatalf("decideCoverage on a repository run = %q, want %q", got, coverageRepositoryScan)
	}
}

// A run whose info matches went to exposures proves nothing about the
// informational findings of its tool: the candidate query leaves them out.
// With the organization filing them as findings, or no projection wired,
// they stay candidates as before.
func TestEvaluateCommandCoverage_KeepsInformationalWhenRouted(t *testing.T) {
	asFindings, err := tenant.NewTenant("Org", "org", "u")
	if err != nil {
		t.Fatal(err)
	}
	st := asFindings.TypedSettings()
	st.EASM.InfoMatchesAsFindings = true
	if err := asFindings.UpdateSettings(st); err != nil {
		t.Fatal(err)
	}
	routed, err := tenant.NewTenant("Org2", "org2", "u")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		projector bool
		tn        *tenant.Tenant
		want      bool
	}{
		"routed to exposures": {projector: true, tn: routed, want: true},
		"filed as findings":   {projector: true, tn: asFindings, want: false},
		"no projection wired": {projector: false, tn: routed, want: false},
	} {
		svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"})
		svc.tenantRepo = settingsTenantRepo{t: tc.tn}
		if tc.projector {
			svc.templateMatches = &fakeTemplateMatches{}
		}
		svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
		if repo.query.KeepInformational != tc.want {
			t.Errorf("%s: KeepInformational = %v, want %v", name, repo.query.KeepInformational, tc.want)
		}
	}
}
