package ingest

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func implementsManifest(tool string, implements []string, produces ...string) sensor.Manifest {
	m := contractManifest(tool, produces...)
	m.Tools[0].Contract.Implements = implements
	return m
}

func openPortReport(tool, claimed string) *ctis.Report {
	r := &ctis.Report{
		Metadata: ctis.ReportMetadata{ID: testReportID},
		Tool:     &ctis.Tool{Name: tool},
		Assets: []ctis.Asset{
			{ID: "ip", Type: ctis.AssetTypeIPAddress, Value: "192.0.2.10"},
			{ID: "svc", Type: ctis.AssetTypeService, Value: "192.0.2.10:443/tcp"},
		},
	}
	setReportCapability(r, claimed)
	return r
}

// The capability of a command-bound report comes from the command's tool,
// never from the sensor alone.
func TestBoundCapability(t *testing.T) {
	agt := tenantSensor()
	src := &fakeContracts{byKey: map[manifestKey]sensor.Manifest{
		{tenantKey(agt.TenantID), agt.ID}: implementsManifest("acme-ports", []string{"scan.ports@1"}, "asset:ip_address", "asset:service"),
	}}
	s := &Service{logger: logger.NewNop(), results: &policyResults{mode: sensorresult.ModeWarn}, contracts: src}
	ctx := context.Background()

	cases := []struct {
		name, tool, claim, want string
	}{
		// A third-party tool: its declared implements decide.
		{"declared", "acme-ports", "", "scan.ports@1"},
		// SECURITY: a claim outside the tool's capabilities is replaced.
		{"claim outside", "acme-ports", "secrets.code@1", "scan.ports@1"},
		// A built-in: the catalog decides.
		{"catalog", "naabu", "", "scan.ports@1"},
		// naabu also runs host discovery, only for a job that names it: a
		// report naming it is host discovery, any other is a port scan.
		{"by capability", "naabu", "discover.hosts@1", "discover.hosts@1"},
		{"by capability, foreign claim", "naabu", "secrets.code@1", "scan.ports@1"},
		// trivy has several stages: only a matching claim picks one.
		{"several, no claim", "trivy", "", ""},
		{"several, matching claim", "trivy", "container.image@1", "container.image@1"},
		{"several, foreign claim", "trivy", "scan.ports@1", ""},
		// A tool nobody knows: no capability, whatever it claims.
		{"unknown tool", "mystery", "scan.ports@1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := openPortReport(tc.tool, tc.claim)
			got, _, _ := s.bindOutputTypes(ctx, agt, *agt.TenantID, boundCommand(tc.tool), r, Options{})
			if reportCapability(got) != tc.want {
				t.Fatalf("capability %q, want %q", reportCapability(got), tc.want)
			}
		})
	}
}

// Another tenant's manifest never names the capability of a report.
func TestBoundCapabilityIsTenantScoped(t *testing.T) {
	owner, other := tenantSensor(), tenantSensor()
	src := &fakeContracts{byKey: map[manifestKey]sensor.Manifest{
		{tenantKey(owner.TenantID), owner.ID}: implementsManifest("acme-ports", []string{"scan.ports@1"}, "asset:ip_address"),
	}}
	s := &Service{logger: logger.NewNop(), results: &policyResults{mode: sensorresult.ModeWarn}, contracts: src}
	other.ID = owner.ID // same sensor id, another tenant
	got, _, _ := s.bindOutputTypes(context.Background(), other, *other.TenantID, boundCommand("acme-ports"), openPortReport("acme-ports", "scan.ports@1"), Options{})
	if reportCapability(got) != "" {
		t.Fatalf("a foreign tenant's declaration bound the capability: %q", reportCapability(got))
	}
}

// Port closure is keyed by capability: a third-party port scanner bound to
// scan.ports gets it, without being in a name list.
func TestPortScanReportByCapability(t *testing.T) {
	r := openPortReport("acme-ports", "scan.ports@1")
	if !isPortScanReport(r) {
		t.Fatal("a scan.ports report is a port scan")
	}
	setReportCapability(r, "probe.http@1")
	if isPortScanReport(r) {
		t.Fatal("a probe.http report is not a port scan")
	}
	setReportCapability(r, "")
	r.Tool.Name = "naabu"
	if !isPortScanReport(r) {
		t.Fatal("an unbound report of a known port scanner keeps the name rule")
	}
	if isPortScanReport(nil) || isPortScanReport(&ctis.Report{}) {
		t.Fatal("nil or toolless")
	}
}

// A report that misses its capability's required output is applied (warn).
func TestCapabilityContractWarnsAndApplies(t *testing.T) {
	agt := tenantSensor()
	s := &Service{logger: logger.NewNop(), results: &policyResults{mode: sensorresult.ModeQuarantine}}
	r := &ctis.Report{Metadata: ctis.ReportMetadata{ID: testReportID}, Tool: &ctis.Tool{Name: "naabu"},
		Assets: []ctis.Asset{{ID: "ip", Type: ctis.AssetTypeIPAddress, Value: "192.0.2.10"}}} // no ports
	got, _, _ := s.bindOutputTypes(context.Background(), agt, *agt.TenantID, boundCommand("naabu"), r, Options{})
	if len(got.Assets) != 1 || reportCapability(got) != "scan.ports@1" {
		t.Fatalf("applied %+v capability %q", got.Assets, reportCapability(got))
	}
}

func TestSanitizeToolContractImplements(t *testing.T) {
	base := func() *sensor.ToolContract {
		return &sensor.ToolContract{APIVersion: sensor.ToolContractAPIVersion, Digest: "sha256:" + string(make64('b')),
			Version: "2.0.0", Class: "target-scan", Tier: "T1", Produces: []string{"asset:service"}}
	}
	c := base()
	c.Implements = []string{"scan.ports@1", "scan.ports@1"}
	c.Origin, c.Batch = sensor.ToolOriginBuiltin, true
	got, why := sensor.SanitizeToolContract(c)
	if got == nil || len(got.Implements) != 1 || !got.ImplementsCapability("scan.ports@1") || got.Origin != "builtin" || !got.Batch {
		t.Fatalf("sanitized %+v (%s)", got, why)
	}
	for name, mut := range map[string]func(*sensor.ToolContract){
		"no major":   func(c *sensor.ToolContract) { c.Implements = []string{"scan.ports"} },
		"look-alike": func(c *sensor.ToolContract) { c.Implements = []string{"Scan.Ports@1"} },
		"unknown":    func(c *sensor.ToolContract) { c.Implements = []string{"scan.everything@1"} },
		"origin":     func(c *sensor.ToolContract) { c.Origin = "certified" },
		"too many": func(c *sensor.ToolContract) {
			for i := 0; i < 17; i++ {
				c.Implements = append(c.Implements, "scan.ports@1")
			}
		},
	} {
		c := base()
		mut(c)
		if got, _ := sensor.SanitizeToolContract(c); got != nil {
			t.Errorf("%s: accepted %+v", name, got)
		}
	}
	if (*sensor.ToolContract)(nil).ImplementsCapability("scan.ports@1") {
		t.Fatal("nil contract")
	}
}

// A takeover check runs as a nuclei template scan, so the sensor names
// vuln.templates in its report; the finding still belongs to the check the
// command was for. A report of another job cannot name the check itself.
func TestBoundCapability_TakeoverCheckKeepsItsSource(t *testing.T) {
	for name, tc := range map[string]struct {
		payload, claimed, want string
		source                 vulnerability.FindingSource
	}{
		"takeover check":     {`{"scanner":"nuclei","step_capability":"check.takeover@1"}`, "vuln.templates@1", "check.takeover@1", vulnerability.FindingSourceEASM},
		"template scan":      {`{"scanner":"nuclei","capability":"vuln.templates@1"}`, "vuln.templates@1", "vuln.templates@1", vulnerability.FindingSourceDAST},
		"not the tool's own": {`{"scanner":"nuclei","step_capability":"scan.ports@1"}`, "vuln.templates@1", "vuln.templates@1", vulnerability.FindingSourceDAST},
	} {
		s := &Service{logger: logger.NewNop()}
		b := CommandBinding(&command.Command{ID: shared.NewID(), Type: command.CommandTypeScan, Payload: json.RawMessage(tc.payload)})
		r := &ctis.Report{Metadata: ctis.ReportMetadata{ID: testReportID}, Tool: &ctis.Tool{Name: "nuclei"},
			Findings: []ctis.Finding{{ID: "f", Type: ctis.FindingTypeVulnerability, Title: "x"}}}
		setReportCapability(r, tc.claimed)
		got, _, _ := s.bindOutputTypes(context.Background(), &sensor.Sensor{ID: shared.NewID()}, shared.NewID(), b, r, Options{})
		if c := reportCapability(got); c != tc.want {
			t.Errorf("%s: capability %q, want %q", name, c, tc.want)
		}
		if src := reportFindingSource(got); src != tc.source {
			t.Errorf("%s: source %q, want %q", name, src, tc.source)
		}
	}
}
