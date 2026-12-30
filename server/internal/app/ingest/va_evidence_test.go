package ingest

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// fakeVAStore keeps evidence in memory.
type fakeVAStore struct {
	keys     []vaevidence.Key
	checks   []vaevidence.HostCheck
	stored   map[string]vaevidence.StoredFinding
	open     []shared.ID
	results  []vaevidence.Result
	triggers []vaevidence.Trigger
	resolved []shared.ID
	pending  []shared.ID
	byCmd    map[string][]vaevidence.HostCheck
}

func (f *fakeVAStore) RecordFindingKeys(_ context.Context, _ shared.ID, _ string, keys []vaevidence.Key) error {
	f.keys = append(f.keys, keys...)
	return nil
}

func (f *fakeVAStore) RecordHostChecks(_ context.Context, _ shared.ID, _ string, cmd *shared.ID, checks []vaevidence.HostCheck) error {
	for i := range checks {
		checks[i].ID = shared.NewID().String()
	}
	f.checks = append(f.checks, checks...)
	if cmd != nil {
		if f.byCmd == nil {
			f.byCmd = map[string][]vaevidence.HostCheck{}
		}
		f.byCmd[cmd.String()] = append(f.byCmd[cmd.String()], checks...)
	}
	return nil
}

func (f *fakeVAStore) HostChecksOfCommand(_ context.Context, _, cmd shared.ID) ([]vaevidence.HostCheck, error) {
	return f.byCmd[cmd.String()], nil
}

func (f *fakeVAStore) HostChecksFor(_ context.Context, _ shared.ID, _ string, _, _ []string, after time.Time) ([]vaevidence.HostCheck, error) {
	var out []vaevidence.HostCheck
	for _, c := range f.checks {
		if c.CheckedAt.After(after) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeVAStore) OpenFindingsForHosts(context.Context, shared.ID, string, []string, []string) ([]shared.ID, error) {
	return f.open, nil
}

func (f *fakeVAStore) FindingFactsFor(_ context.Context, _ shared.ID, _ string, ids []shared.ID) ([]vaevidence.StoredFinding, error) {
	var out []vaevidence.StoredFinding
	for _, id := range ids {
		if s, ok := f.stored[id.String()]; ok {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeVAStore) RecordFindingChecks(_ context.Context, _ shared.ID, _ string, trig vaevidence.Trigger, _ *shared.ID, results []vaevidence.Result) error {
	f.results = append(f.results, results...)
	for range results {
		f.triggers = append(f.triggers, trig)
	}
	return nil
}

func (f *fakeVAStore) PendingMitigated(context.Context, shared.ID, shared.ID, string) ([]shared.ID, error) {
	return f.pending, nil
}

func (f *fakeVAStore) ResolveVerified(_ context.Context, _ shared.ID, _ string, _ vaevidence.Trigger, ids []shared.ID) ([]shared.ID, error) {
	f.resolved = append(f.resolved, ids...)
	return ids, nil
}

var (
	vaSeen    = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	vaChecked = vaSeen.Add(48 * time.Hour)
	vaMod     = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
)

// storedVA is an open finding sighted on host-a (198.51.100.5) with a local
// check on 445/tcp.
func storedVA(id shared.ID) vaevidence.StoredFinding {
	return vaevidence.StoredFinding{ID: id.String(), HasKey: true, LastSeen: vaSeen, Key: vaevidence.Key{
		Identity: vaevidence.Identity{IP: "198.51.100.5", Repository: "1", HostUUID: "host-a"},
		PluginID: "187201", Port: 445, Proto: "tcp", PluginType: "local", PluginFamily: "Windows",
		PluginModDate: vaMod, SourceLastSeen: vaSeen,
	}}
}

// hostCheckProperty is the connector's host check of host-a.
func hostCheckProperty(credentialed string, found ...string) map[string]any {
	f := make([]any, 0, len(found)+1)
	f = append(f, "19506:0/tcp")
	for _, x := range found {
		f = append(f, x)
	}
	return map[string]any{
		"v": float64(1), "scan_result_id": "4711", "checked_at": vaChecked.Format(time.RFC3339),
		"completed": true, "alive": true, "credentialed": credentialed, "feed_version": "202612010000",
		"policy_id": "12", "policy_families": []any{"Windows"}, "policy_complete": true,
		"open_ports": []any{"445/tcp"}, "found": f, "found_complete": true,
	}
}

// vaReportOf is a Tenable.sc report naming host-a with its host check and,
// when mitigated, a mitigated row of plugin 187201.
func vaReportOf(check map[string]any, mitigated bool) *ctis.Report {
	machine := ctis.Asset{ID: "ip:198.51.100.5", Type: ctis.AssetTypeIPAddress, Value: "198.51.100.5", Name: "198.51.100.5",
		SourceRefs:  []ctis.SourceRef{{System: "tenable_sc", ID: "host:HOST-A"}},
		Identifiers: &ctis.AssetIdentifiers{MACAddresses: []string{"AA:BB:CC:DD:EE:FF"}},
		Properties:  ctis.Properties{"tenable_repository_id": "1"}}
	if check != nil {
		machine.Properties[vaHostCheckProperty] = check
	}
	svc := ctis.Asset{ID: "svc:198.51.100.5:445/tcp", Type: ctis.AssetTypeService, Value: "198.51.100.5:445/tcp", Name: "198.51.100.5:445/tcp"}
	r := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "tenable_sc"},
		Assets:        []ctis.Asset{machine, svc},
		Relationships: []ctis.Relationship{{Type: ctis.RelExposes, FromRef: machine.ID, ToRef: svc.ID}}}
	if mitigated {
		last := vaSeen
		fixed := vaChecked
		r.Findings = append(r.Findings, ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "SMB", Severity: ctis.SeverityHigh,
			RuleID: "187201", AssetRef: svc.ID, Category: "Windows", Status: ctis.FindingStatusResolved,
			Network:         &ctis.NetworkLocation{Host: "198.51.100.5", Port: 445, Transport: "tcp"},
			LastSeenAt:      &last,
			SourceLifecycle: &ctis.SourceLifecycle{LastFixedAt: &fixed},
			Properties: ctis.Properties{"tenable_plugin_type": "local", "tenable_plugin_mod_date": vaMod.Format(time.RFC3339),
				"tenable_repository_id": "1"}})
	}
	return r
}

func TestVAReport_KeysAndHostChecks(t *testing.T) {
	rep := vaReportOf(hostCheckProperty("yes"), true)
	r := newVAReport(rep)
	require.NotNil(t, r)
	k, ok := r.key("fp-1", &rep.Findings[0])
	require.True(t, ok)
	assert.Equal(t, vaevidence.Identity{IP: "198.51.100.5", Repository: "1", HostUUID: "host-a", MACs: []string{"aa:bb:cc:dd:ee:ff"}}, k.Identity)
	assert.Equal(t, "187201", k.PluginID)
	assert.Equal(t, 445, k.Port)
	assert.Equal(t, "tcp", k.Proto)
	assert.Equal(t, "local", k.PluginType)
	assert.Equal(t, "Windows", k.PluginFamily)
	assert.True(t, k.PluginModDate.Equal(vaMod))
	checks := r.hostChecks()
	require.Len(t, checks, 1)
	c := checks[0]
	assert.Equal(t, "host-a", c.Identity.HostUUID)
	assert.Equal(t, vaevidence.CredentialYes, c.Credential)
	assert.True(t, c.Completed && c.Alive && c.FoundComplete)
	assert.Equal(t, "4711", c.ScanRef)
	assert.Equal(t, []string{"445/tcp"}, c.OpenPorts)
	assert.True(t, c.FeedVersion.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)))

	// Another tool's report is not indexed.
	other := vaReportOf(hostCheckProperty("yes"), false)
	other.Tool.Name = "nessus_file"
	assert.Nil(t, newVAReport(other))
}

func TestParseVAHostCheck_RefusesUnreadable(t *testing.T) {
	for name, mut := range map[string]func(m map[string]any){
		"no version":       func(m map[string]any) { delete(m, "v") },
		"another version":  func(m map[string]any) { m["v"] = float64(2) },
		"no time":          func(m map[string]any) { delete(m, "checked_at") },
		"a time far ahead": func(m map[string]any) { m["checked_at"] = time.Now().Add(48 * time.Hour).Format(time.RFC3339) },
	} {
		t.Run(name, func(t *testing.T) {
			m := hostCheckProperty("yes")
			mut(m)
			_, ok := parseVAHostCheck(m)
			assert.False(t, ok)
		})
	}
	m := hostCheckProperty("root")
	c, ok := parseVAHostCheck(m)
	require.True(t, ok)
	assert.Equal(t, vaevidence.CredentialUnknown, c.Credential, "an unknown credential state is unknown, never yes")

	big := make([]any, vaMaxListEntries+1)
	for i := range big {
		big[i] = "1:0/tcp"
	}
	m = hostCheckProperty("yes")
	m["found"] = big
	c, ok = parseVAHostCheck(m)
	require.True(t, ok)
	assert.False(t, c.FoundComplete, "a capped list is incomplete")
}

// runVAMitigated runs a report with a mitigated row through the processor,
// with evidence wired.
func runVAMitigated(t *testing.T, store *fakeVAStore, report *ctis.Report, match shared.ID) (*Output, *sourceResolveRepo) {
	t.Helper()
	repo := &sourceResolveRepo{match: []shared.ID{match}}
	tenantID := shared.NewID()
	p := NewFindingProcessor(repo, nil, nil, logger.NewNop())
	p.sourceResolveMode = SourceResolveEnforce
	p.closureSettings = fixedClosure{Mode: tenant.ClosingModeAuto}
	p.vaStore = store
	cmd := shared.NewID()
	scope := newAlterScope(Binding{Kind: BindingCommand, Tool: "tenable_sc", CommandType: command.CommandTypeConnectorSync, CommandID: &cmd})
	out := &Output{}
	p.recordVAHostChecks(context.Background(), tenantID, report, scope)
	err := p.processBatch(context.Background(), newTestSensor(t, tenantID), tenantID, report,
		map[string]shared.ID{"ip:198.51.100.5": shared.NewID(), "svc:198.51.100.5:445/tcp": shared.NewID()},
		branch.BranchTypeRules{}, out, map[string]shared.ID{}, false, scope, vulnerability.SourceIdentity{})
	require.NoError(t, err)
	return out, repo
}

// Mode A: Tenable.sc's "mitigated" closes a finding only with a host check
// of the same machine that proves the check ran.
func TestVAEvidence_MitigatedNeedsAHostCheck(t *testing.T) {
	id := shared.NewID()
	t.Run("no host check: stays open, not verified", func(t *testing.T) {
		store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{id.String(): storedVA(id)}}
		out, _ := runVAMitigated(t, store, vaReportOf(nil, true), id)
		assert.Equal(t, 0, out.FindingsSourceResolved)
		require.Len(t, store.results, 1)
		assert.Equal(t, vaevidence.ResultNotVerified, store.results[0].Result)
		assert.Equal(t, vaevidence.ReasonNoCheck, store.results[0].Reason)
		require.Len(t, store.keys, 1, "the mitigated row's machine and check are remembered")
		assert.Equal(t, "host-a", store.keys[0].Identity.HostUUID)
	})
	t.Run("a credentialed host check: closed", func(t *testing.T) {
		store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{id.String(): storedVA(id)}}
		out, _ := runVAMitigated(t, store, vaReportOf(hostCheckProperty("yes"), true), id)
		assert.Equal(t, 1, out.FindingsSourceResolved)
		require.Len(t, store.results, 1)
		assert.Equal(t, vaevidence.ResultFixed, store.results[0].Result)
		assert.Equal(t, []vaevidence.Trigger{vaevidence.TriggerMitigated}, store.triggers)
	})
	t.Run("the login failed: stays open", func(t *testing.T) {
		store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{id.String(): storedVA(id)}}
		out, _ := runVAMitigated(t, store, vaReportOf(hostCheckProperty("failed"), true), id)
		assert.Equal(t, 0, out.FindingsSourceResolved)
		require.Len(t, store.results, 1)
		assert.Equal(t, vaevidence.ReasonLoginFailed, store.results[0].Reason)
	})
	t.Run("another machine now has the address: stays open", func(t *testing.T) {
		s := storedVA(id)
		s.Key.Identity.HostUUID = "host-old"
		store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{id.String(): s}}
		out, _ := runVAMitigated(t, store, vaReportOf(hostCheckProperty("yes"), true), id)
		assert.Equal(t, 0, out.FindingsSourceResolved)
		assert.Equal(t, vaevidence.ReasonDifferentMachine, store.results[0].Reason)
	})
}

// vaRescanService is a service whose one run is a completed Tenable.sc
// connector scan that reported host checks.
func vaRescanService(t *testing.T, mode CoverageAutoResolveMode, store *fakeVAStore) (*Service, *coverageFindingRepo, shared.ID) {
	t.Helper()
	cmd := shared.NewID()
	cov := &ingestreport.CommandCoverage{CommandType: string(command.CommandTypeConnectorScan), CommandStatus: "completed",
		Result: json.RawMessage(`{}`),
		Reports: []ingestreport.CoverageReport{{ReportID: "r-1", State: protov2.StateCompleted, ToolName: "tenable_sc",
			Integrity: protov2.IntegritySingle, Header: coverageHeader(t, "tenable_sc", ctis.ReportMetadata{CoverageType: "partial"})}}}
	repo := &coverageFindingRepo{cov: cov}
	svc := &Service{logger: logger.NewNop(), findingRepo: repo, findingProcessor: &FindingProcessor{logger: logger.NewNop()}}
	svc.SetCoverageAutoResolve(mode, DefaultBlindingGuard())
	svc.SetClosureSettings(fixedClosure{Mode: tenant.ClosingModeAuto})
	svc.SetVAEvidenceStore(store)
	return svc, repo, cmd
}

func goodCheck(found ...string) vaevidence.HostCheck {
	return vaevidence.HostCheck{ID: shared.NewID().String(),
		Identity:  vaevidence.Identity{IP: "198.51.100.5", Repository: "9", HostUUID: "host-a"},
		CheckedAt: vaChecked, Completed: true, Alive: true, Credential: vaevidence.CredentialYes,
		FeedVersion: vaChecked, PolicyFamilies: []string{"Windows"}, OpenPorts: []string{"445/tcp"},
		Found: append([]string{"19506:0/tcp"}, found...), FoundComplete: true}
}

// Mode B: Tenable.sc no longer knows the old finding (rotation removed the
// host); the rescan of the same machine decides, by evidence.
func TestVAEvidence_RescanClosesOnlyProvenFindings(t *testing.T) {
	fixed, notInPolicy, other := shared.NewID(), shared.NewID(), shared.NewID()
	lf := storedVA(notInPolicy)
	lf.Key.PluginID = "222"
	ot := storedVA(other)
	ot.Key.Identity.HostUUID = "host-b" // another machine on the same address
	store := &fakeVAStore{
		stored: map[string]vaevidence.StoredFinding{fixed.String(): storedVA(fixed), notInPolicy.String(): lf, other.String(): ot},
		open:   []shared.ID{fixed, notInPolicy, other},
	}
	svc, repo, cmd := vaRescanService(t, CoverageAutoResolveEnforce, store)
	c := goodCheck()
	store.byCmd = map[string][]vaevidence.HostCheck{cmd.String(): {c}}
	store.checks = []vaevidence.HostCheck{c}
	// Plugin 222's family was not in the scan policy: its absence proves
	// nothing.
	lf.Key.PluginFamily = "Databases"
	store.stored[notInPolicy.String()] = lf

	out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), cmd)
	assert.Equal(t, vaReasonEvaluated, out.Reason)
	assert.Equal(t, []shared.ID{fixed}, store.resolved)
	assert.Empty(t, repo.resolved, "the run-wide rule closes nothing for a connector scan")
	reasons := map[string]string{}
	for _, r := range store.results {
		reasons[r.FindingID] = r.Result + "/" + r.Reason
	}
	assert.Equal(t, "fixed/", reasons[fixed.String()])
	assert.Equal(t, "not_verified/"+vaevidence.ReasonNotInPolicy, reasons[notInPolicy.String()])
	assert.Equal(t, "not_verified/"+vaevidence.ReasonDifferentMachine, reasons[other.String()])
}

// A part of the rescan that was not saved, or was saved later than newer scans
// may have looked, may hold the finding: nothing closes.
func TestVAEvidence_LostReportClosesNothing(t *testing.T) {
	for want, lose := range map[string]func(*ingestreport.CoverageReport){
		coverageReportNotCompleted: func(r *ingestreport.CoverageReport) { r.State = protov2.StateFailed },
		coverageReportRanAgain:     func(r *ingestreport.CoverageReport) { r.RanAgain = true },
	} {
		fixed := shared.NewID()
		store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{fixed.String(): storedVA(fixed)}, open: []shared.ID{fixed}}
		svc, repo, cmd := vaRescanService(t, CoverageAutoResolveEnforce, store)
		c := goodCheck()
		store.byCmd, store.checks = map[string][]vaevidence.HostCheck{cmd.String(): {c}}, []vaevidence.HostCheck{c}
		lost := repo.cov.Reports[0]
		lose(&lost)
		repo.cov.Reports = append(repo.cov.Reports, lost)
		out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), cmd)
		assert.Equal(t, want, out.Reason)
		assert.Empty(t, store.resolved, want)
	}
}

func TestVAEvidence_RescanDryRunAndNoChecks(t *testing.T) {
	id := shared.NewID()
	store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{id.String(): storedVA(id)}, open: []shared.ID{id}}
	svc, _, cmd := vaRescanService(t, CoverageAutoResolveDryRun, store)
	out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), cmd)
	assert.Equal(t, vaReasonNoChecks, out.Reason, "a connector release without host checks closes nothing")
	assert.Empty(t, store.resolved)

	c := goodCheck()
	store.byCmd = map[string][]vaevidence.HostCheck{cmd.String(): {c}}
	store.checks = []vaevidence.HostCheck{c}
	out = svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), cmd)
	assert.Equal(t, []shared.ID{id}, out.WouldResolve)
	assert.Empty(t, store.resolved, "a dry run closes nothing")
}

// Switching the rotation mode closes nothing and loses nothing: the same
// evidence gives the same answer; only an address match into the rotation
// repository depends on the connector's repositories.
func TestVAEvidence_ModeSwitch(t *testing.T) {
	id := shared.NewID()
	s := storedVA(id)
	s.Key.Identity.HostUUID = "" // address only
	c := goodCheck()
	c.Identity.HostUUID = ""
	f := s.Finding()
	// Rotation off (A): the check in repository 9 is another network.
	a := vaevidence.Verify(f, []vaevidence.HostCheck{c}, vaevidence.TriggerRescan, vaevidence.Options{})
	assert.Equal(t, vaevidence.ResultNotVerified, a.Result)
	// Rotation on (B), repository 9 is its rotation repository.
	b := vaevidence.Verify(f, []vaevidence.HostCheck{c}, vaevidence.TriggerRescan,
		vaevidence.Options{RotationRepositories: map[string]bool{"9": true}})
	assert.Equal(t, vaevidence.ResultFixed, b.Result)
	// B -> A later: the rotation repositories stay remembered by the
	// connector, so the answer for the same evidence does not change.
	again := vaevidence.Verify(f, []vaevidence.HostCheck{c}, vaevidence.TriggerRescan,
		vaevidence.Options{RotationRepositories: map[string]bool{"9": true}})
	assert.Equal(t, b, again)
}

func TestVAEvidence_ReevaluateMitigatedAfterTheSync(t *testing.T) {
	id := shared.NewID()
	store := &fakeVAStore{stored: map[string]vaevidence.StoredFinding{id.String(): storedVA(id)}, pending: []shared.ID{id}}
	svc, _, cmd := vaRescanService(t, CoverageAutoResolveEnforce, store)
	svc.findingProcessor.sourceResolveMode = SourceResolveEnforce
	assert.Equal(t, 0, svc.ReevaluateMitigated(context.Background(), shared.NewID(), cmd, "tenable_sc"), "no host check yet")

	store.checks = []vaevidence.HostCheck{goodCheck()}
	store.checks[0].Identity.Repository = "1"
	assert.Equal(t, 1, svc.ReevaluateMitigated(context.Background(), shared.NewID(), cmd, "tenable_sc"))
	assert.Equal(t, []shared.ID{id}, store.resolved)
	assert.Equal(t, 0, svc.ReevaluateMitigated(context.Background(), shared.NewID(), cmd, "nuclei"), "another tool is never evaluated")
}

func TestVACheckedNames(t *testing.T) {
	c := goodCheck("187201:445/tcp", "11219:22/tcp")
	c.Identity.FQDN = "host-a.example.com"
	v6 := vaevidence.HostCheck{Identity: vaevidence.Identity{IP: "2001:db8::5"}, OpenPorts: []string{"443/tcp"}}
	names, uuids := vaCheckedNames([]vaevidence.HostCheck{c, c, v6})
	assert.ElementsMatch(t, []string{
		"198.51.100.5", "198.51.100.5:445/tcp", "198.51.100.5:22/tcp",
		"host-a.example.com", "host-a.example.com:445/tcp", "host-a.example.com:22/tcp",
		"2001:db8::5", "[2001:db8::5]:443/tcp",
	}, names)
	assert.Equal(t, []string{"host-a"}, uuids)
}

// A host whose every finding is fixed is reported with its host check and no
// finding: the check is recorded all the same, and only for a report bound to
// a connector command of the same tool. It is evidence, never an attribute
// of the asset.
func TestVAEvidence_HostCheckWithoutFindings(t *testing.T) {
	cmd := shared.NewID()
	bound := func(kind BindingKind, tool string, typ command.CommandType) *alterScope {
		return newAlterScope(Binding{Kind: kind, Tool: tool, CommandType: typ, CommandID: &cmd})
	}
	for name, tc := range map[string]struct {
		scope *alterScope
		want  int
	}{
		"a connector scan":           {bound(BindingCommand, "tenable_sc", command.CommandTypeConnectorScan), 1},
		"a connector sync":           {bound(BindingCommand, "tenable_sc", command.CommandTypeConnectorSync), 1},
		"a command of another tool":  {bound(BindingCommand, "nuclei", command.CommandTypeConnectorScan), 0},
		"another kind of command":    {bound(BindingCommand, "tenable_sc", command.CommandTypeScan), 0},
		"a report without a command": {newAlterScope(Binding{Kind: BindingUnsolicited}), 0},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeVAStore{}
			p := &FindingProcessor{logger: logger.NewNop(), vaStore: store}
			report := vaReportOf(hostCheckProperty("yes"), false)
			require.Empty(t, report.Findings)
			p.recordVAHostChecks(context.Background(), shared.NewID(), report, tc.scope)
			assert.Len(t, store.checks, tc.want)
		})
	}
	report := vaReportOf(hostCheckProperty("yes"), false)
	ap := &AssetProcessor{logger: logger.NewNop(), propsValidator: validator.NewPropertiesValidator()}
	props := ap.buildPropertiesFromCTIS(&report.Assets[0])
	assert.NotContains(t, props, vaHostCheckProperty)
	assert.Equal(t, "1", props["tenable_repository_id"])
}
