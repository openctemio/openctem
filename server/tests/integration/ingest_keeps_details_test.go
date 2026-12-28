package integration

// Intake keeps every value of a details block (web3, misconfiguration,
// compliance), whatever type the report gives the finding, and a block never
// changes the finding: not its key, type, deadline, priority or practice.

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/refingerprint"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func detailFinding(typ ctis.FindingType, set func(*ctis.Finding)) ctis.Finding {
	f := ctis.Finding{Type: typ, Title: "Detail finding", Severity: ctis.SeverityMedium, RuleID: "detail-1",
		Location: &ctis.FindingLocation{Path: "src/detail.sol", StartLine: 7}}
	set(&f)
	return f
}

type detailCase struct {
	name     string
	finding  ctis.Finding
	wantType string
	// where the value is stored: a SQL expression on findings f, and the value
	expr, want string
}

func detailCases() []detailCase {
	web3 := func(typ ctis.FindingType, w ctis.Web3VulnerabilityDetails) ctis.Finding {
		return detailFinding(typ, func(f *ctis.Finding) { f.Web3 = &w })
	}
	misconfig := func(typ ctis.FindingType, m ctis.MisconfigurationDetails) ctis.Finding {
		return detailFinding(typ, func(f *ctis.Finding) { f.Misconfiguration = &m })
	}
	compliance := func(typ ctis.FindingType, c ctis.ComplianceDetails) ctis.Finding {
		return detailFinding(typ, func(f *ctis.Finding) { f.Compliance = &c })
	}
	const vuln, weak = ctis.FindingTypeVulnerability, ctis.FindingTypeWeakness
	return []detailCase{
		{"function selector", web3(weak, ctis.Web3VulnerabilityDetails{FunctionSelector: "0xa9059cbb"}),
			"vulnerability", `f.metadata->'reported_web3'->>'function_selector'`, "0xa9059cbb"},
		{"bytecode offset", web3(weak, ctis.Web3VulnerabilityDetails{BytecodeOffset: 6699}),
			"vulnerability", `f.metadata->'reported_web3'->>'bytecode_offset'`, "6699"},
		{"chain of a vulnerability", web3(vuln, ctis.Web3VulnerabilityDetails{Chain: "ethereum", SWCID: "SWC-107"}),
			"vulnerability", `(f.metadata->'reported_web3'->>'chain') || ' ' || (f.metadata->'reported_web3'->>'swc_id')`, "ethereum SWC-107"},
		{"flash loan of a contract finding", web3(weak, ctis.Web3VulnerabilityDetails{Chain: "ethereum", FlashLoan: &ctis.FlashLoanIssue{Provider: "example"}}),
			"web3", `f.metadata->'web3_flash_loan'->>'provider'`, "example"},
		{"policy name", misconfig(weak, ctis.MisconfigurationDetails{PolicyName: "Bucket is private"}),
			"vulnerability", `f.metadata->'reported_misconfiguration'->>'policy_name'`, "Bucket is private"},
		{"cause", misconfig(weak, ctis.MisconfigurationDetails{Cause: "acl\x00 = public-read"}),
			"vulnerability", `f.metadata->'reported_misconfiguration'->>'cause'`, "acl = public-read"},
		{"cloud service", misconfig(ctis.FindingTypeMisconfiguration, ctis.MisconfigurationDetails{PolicyID: "P-1", Service: "s3"}),
			"misconfiguration", `f.metadata->>'misconfig_service'`, "s3"},
		{"control description of a weakness", compliance(weak, ctis.ComplianceDetails{ControlDescription: "Validate input"}),
			"vulnerability", `f.metadata->'reported_compliance'->>'control_description'`, "Validate input"},
		{"framework version of a misconfiguration", detailFinding(ctis.FindingTypeMisconfiguration, func(f *ctis.Finding) {
			f.Misconfiguration = &ctis.MisconfigurationDetails{PolicyID: "P-1"}
			f.Compliance = &ctis.ComplianceDetails{Framework: "pci_dss", FrameworkVersion: "4.0", ControlID: "1.2.1"}
		}), "misconfiguration", `f.metadata->'reported_compliance'->>'framework_version'`, "4.0"},
		{"contract of a finding with a CVE", detailFinding(vuln, func(f *ctis.Finding) {
			f.Vulnerability = &ctis.VulnerabilityDetails{IDs: cveIDsOf("CVE-2099-10001")}
			f.Web3 = &ctis.Web3VulnerabilityDetails{Chain: "ethereum"}
		}), "vulnerability", `f.metadata->'reported_web3'->>'chain'`, "ethereum"},
	}
}

func detailValue(t *testing.T, g *goldenRig, tn v2Tenant, expr string) (id, fp, typ, value string) {
	t.Helper()
	rows := g.rows(t, tn)
	if len(rows) != 1 {
		t.Fatalf("%d findings, want 1", len(rows))
	}
	if err := g.r.db.QueryRowContext(context.Background(), `SELECT f.id, f.fingerprint, COALESCE(f.finding_type, ''),
		COALESCE((`+expr+`)::text, '') FROM findings f WHERE f.tenant_id = $1`, tn.tenant.String()).Scan(&id, &fp, &typ, &value); err != nil {
		t.Fatal(err)
	}
	return id, fp, typ, value
}

func TestIntakeKeepsDetails_EveryValueIsStored(t *testing.T) {
	g := newGoldenRig(t)
	file := goldenFile{Tool: "example-scanner"}
	file.Asset.Type, file.Asset.Value = ctis.AssetTypeRepository, "github.com/example/details"
	for _, c := range detailCases() {
		t.Run(c.name, func(t *testing.T) {
			tn := g.r.newTenant("example-scanner")
			g.ingest(t, tn, file, "example-scanner", c.finding)
			_, _, typ, value := detailValue(t, g, tn, c.expr)
			if typ != c.wantType || value != c.want {
				t.Errorf("type %q value %q, want %q %q", typ, value, c.wantType, c.want)
			}
		})
	}
}

// decisionsSQL is what a person works by: the deadline, the priority, the
// practice, the type and what hides a finding from a list.
const decisionsSQL = `SELECT jsonb_build_object('type', finding_type, 'source', source, 'severity', severity,
	'status', status, 'practice', practice, 'practice_reason', practice_reason, 'deadline', sla_deadline, 'sla', sla_status,
	'priority', priority_class, 'reason', priority_class_reason, 'out_of_scope', asset_out_of_scope, 'branch_only', branch_only,
	'assigned', assigned_to, 'campaign', pentest_campaign_id, 'compliance', compliance_framework,
	'fingerprint', fingerprint)::text FROM findings WHERE id = $1`

func detailDecisions(t *testing.T, g *goldenRig, id string) string {
	t.Helper()
	var out string
	if err := g.r.db.QueryRowContext(context.Background(), decisionsSQL, id).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A finding stored before the details were kept: the same report again
// updates that row and fills in the details. Its key, type, deadline, priority,
// practice and visibility stay. The start-up re-key and a third report change
// nothing more.
func TestIntakeKeepsDetails_StoredFindingStaysTheSame(t *testing.T) {
	g := newGoldenRig(t)
	svc := rekeyService(&mergeFixture{t: t, db: g.r.db})
	file := goldenFile{Tool: "example-scanner"}
	file.Asset.Type, file.Asset.Value = ctis.AssetTypeRepository, "github.com/example/details"
	for _, c := range detailCases() {
		for _, key := range []string{"current key", "first key"} {
			for _, rule := range []string{"detail-1", ""} {
				t.Run(c.name+", "+key+", rule "+rule, func(t *testing.T) {
					tn := g.r.newTenant("example-scanner")
					f := c.finding
					f.RuleID = rule
					g.ingest(t, tn, file, "example-scanner", f)
					id, _, _, _ := detailValue(t, g, tn, c.expr)
					// The row as the earlier code wrote it, with a deadline and a priority.
					execOK(t, g, `UPDATE findings SET metadata = metadata - 'reported_web3' - 'reported_compliance'
						- 'reported_misconfiguration' - 'web3_flash_loan' - 'misconfig_service',
						sla_deadline = NOW() + INTERVAL '3 days', priority_class = 'P1' WHERE id = $1`, id)
					if key == "first key" {
						row := g.rows(t, tn)[0]
						fp := ingest.VersionOneFingerprint(shared.MustIDFromString(row.asset), &f, &ctis.Tool{Name: "example-scanner"})
						execOK(t, g, `UPDATE findings SET fingerprint = $2, fingerprint_version = 1, identity_key = NULL,
							identity_algo = NULL, identity_fields = NULL WHERE id = $1`, id, fp)
						execOK(t, g, `DELETE FROM finding_fingerprints WHERE finding_id = $1 AND fingerprint <> $2`, id, fp)
					}
					before := detailDecisions(t, g, id)

					g.ingest(t, tn, file, "example-scanner", f)
					id2, _, typ, value := detailValue(t, g, tn, c.expr)
					if id2 != id {
						t.Errorf("another finding: %s, want %s", id2, id)
					}
					if typ != c.wantType || value != c.want {
						t.Errorf("type %q value %q, want %q %q", typ, value, c.wantType, c.want)
					}
					// A first-version key moves to the current one, as before.
					if after := detailDecisions(t, g, id); key == "current key" && after != before {
						t.Errorf("changed by the report:\n%s\nwas\n%s", after, before)
					}

					if _, err := svc.Run(context.Background(), tn.tenant, refingerprint.Options{Apply: true}); err != nil {
						t.Fatal(err)
					}
					g.ingest(t, tn, file, "example-scanner", f)
					if id3, _, _, _ := detailValue(t, g, tn, c.expr); id3 != id {
						t.Errorf("another finding after the re-key: %s, want %s", id3, id)
					}
				})
			}
		}
	}
}

// A new finding is worked on the same way with and without the block: only its
// metadata differs.
func TestIntakeKeepsDetails_NoDecisionFollowsFromTheBlock(t *testing.T) {
	g := newGoldenRig(t)
	file := goldenFile{Tool: "example-scanner"}
	file.Asset.Type, file.Asset.Value = ctis.AssetTypeRepository, "github.com/example/details"
	for _, c := range detailCases() {
		if c.wantType != "vulnerability" {
			continue // the type the report gives; its own block belongs to it
		}
		t.Run(c.name, func(t *testing.T) {
			var got [2]string
			for i, strip := range []bool{false, true} {
				tn := g.r.newTenant("example-scanner")
				f := c.finding
				if strip {
					f.Web3, f.Misconfiguration, f.Compliance = nil, nil, nil
				}
				g.ingest(t, tn, file, "example-scanner", f)
				id, _, _, _ := detailValue(t, g, tn, c.expr)
				if err := g.r.db.QueryRowContext(context.Background(),
					`SELECT (d::jsonb - 'fingerprint')::text FROM (`+decisionsSQL+`) x(d)`, id).Scan(&got[i]); err != nil {
					t.Fatal(err)
				}
			}
			if got[0] != got[1] {
				t.Errorf("with the block:\n%s\nwithout:\n%s", got[0], got[1])
			}
		})
	}
}

// The kept block of a secret finding is masked like the rest of the finding.
func TestIntakeKeepsDetails_SecretStaysHidden(t *testing.T) {
	g := newGoldenRig(t)
	file := goldenFile{Tool: "gitleaks"}
	file.Asset.Type, file.Asset.Value = ctis.AssetTypeRepository, "github.com/example/details"
	raw := "AKIA" + "Q7M2XW9KTR4LZP8D"
	tn := g.r.newTenant("gitleaks")
	g.ingest(t, tn, file, "gitleaks", detailFinding(ctis.FindingTypeSecret, func(f *ctis.Finding) {
		f.Secret = &ctis.SecretDetails{Type: "aws-access-key", MaskedValue: raw}
		f.Location.Snippet = "key = " + raw
		f.Misconfiguration = &ctis.MisconfigurationDetails{Actual: "key is " + raw, Cause: "committed"}
	}))
	_, _, _, cause := detailValue(t, g, tn, `f.metadata->'reported_misconfiguration'->>'cause'`)
	_, _, _, all := detailValue(t, g, tn, `f.metadata`)
	if cause != "committed" {
		t.Errorf("cause %q not kept", cause)
	}
	if strings.Contains(all, raw) {
		t.Error("the metadata holds the secret")
	}
}
