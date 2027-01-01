package handler

import (
	"encoding/json"
	"reflect"
	"regexp"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func answerFields(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A compliance, web3 or misconfiguration field is sent whenever it has a
// value, also when it is the only one the scanner sent. Nothing else in the
// answer changes, the title included, and the CSV export and the answer to an
// outside AI app stay the same.
func TestFindingAnswer_SendsEveryTypeFieldAlone(t *testing.T) {
	type details = vulnerability.TypeDetails
	tests := []struct {
		field string
		want  any
		set   func(*details)
	}{
		{"compliance_framework", "cis", func(d *details) { d.ComplianceFramework = "cis" }},
		{"compliance_framework_version", "1.0.0", func(d *details) { d.Compliance.FrameworkVersion = "1.0.0" }},
		{"compliance_control_id", "5.3.2", func(d *details) { d.ComplianceControlID = "5.3.2" }},
		{"compliance_control_name", "Lock accounts", func(d *details) { d.ComplianceControlName = "Lock accounts" }},
		{"compliance_control_description", "Why", func(d *details) { d.Compliance.ControlDescription = "Why" }},
		{"compliance_result", "fail", func(d *details) { d.ComplianceResult = "fail" }},
		{"compliance_section", "Access", func(d *details) { d.ComplianceSection = "Access" }},

		{"web3_chain", "ethereum", func(d *details) { d.Web3Chain = "ethereum" }},
		{"web3_chain_id", 1.0, func(d *details) { d.Web3ChainID = 1 }},
		{"web3_contract_address", "0xabc", func(d *details) { d.Web3ContractAddress = "0xabc" }},
		{"web3_swc_id", "SWC-107", func(d *details) { d.Web3SWCID = "SWC-107" }},
		{"web3_function_signature", "withdraw(uint256)", func(d *details) { d.Web3FunctionSignature = "withdraw(uint256)" }},
		{"web3_function_selector", "0x2e1a7d4d", func(d *details) { d.Web3.FunctionSelector = "0x2e1a7d4d" }},
		{"web3_tx_hash", "0xfeed", func(d *details) { d.Web3TxHash = "0xfeed" }},
		{"web3_bytecode_offset", 412.0, func(d *details) { d.Web3.BytecodeOffset = 412 }},

		{"misconfig_policy_id", "AVD-1", func(d *details) { d.MisconfigPolicyID = "AVD-1" }},
		{"misconfig_policy_name", "Public access", func(d *details) { d.Misconfig.PolicyName = "Public access" }},
		{"misconfig_resource_type", "aws_s3_bucket", func(d *details) { d.MisconfigResourceType = "aws_s3_bucket" }},
		{"misconfig_resource_name", "example-logs", func(d *details) { d.MisconfigResourceName = "example-logs" }},
		{"misconfig_resource_path", "infra/s3.tf", func(d *details) { d.MisconfigResourcePath = "infra/s3.tf" }},
		{"misconfig_expected", "private", func(d *details) { d.MisconfigExpected = "private" }},
		{"misconfig_actual", "public-read", func(d *details) { d.MisconfigActual = "public-read" }},
		{"misconfig_cause", "No access block", func(d *details) { d.Misconfig.Cause = "No access block" }},
	}

	covered := map[string]bool{}
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceIaC, "scanner", vulnerability.SeverityHigh, "Bucket is public")
	if err != nil {
		t.Fatal(err)
	}
	f.SetLocation("infra/s3.tf", 3, 3, 0, 0)
	plain := f.TypeDetails()
	bare := toFindingResponse(f, noSecrets(t, f))
	row, dto := toFindingExportRow(bare), toFindingDTO(f, "example", true)
	base := answerFields(t, bare)
	for _, tt := range tests {
		covered[tt.field] = true
		t.Run(tt.field, func(t *testing.T) {
			d := plain
			tt.set(&d)
			f.RestoreTypeDetails(d)
			resp := toFindingResponse(f, noSecrets(t, f))
			got := answerFields(t, resp)
			if got[tt.field] != tt.want {
				t.Errorf("%s = %v, want %v", tt.field, got[tt.field], tt.want)
			}
			delete(got, tt.field)
			if !reflect.DeepEqual(got, base) {
				t.Errorf("another field changed:\n got %v\nwant %v", got, base)
			}
			if !reflect.DeepEqual(toFindingExportRow(resp), row) {
				t.Error("the export changed")
			}
			if !reflect.DeepEqual(toFindingDTO(f, "example", true), dto) {
				t.Error("the answer to an outside AI app changed")
			}
		})
	}

	// An unset value stays left out, and so do the numbers 0; a new field of
	// these three groups belongs in the table above.
	group := regexp.MustCompile(`^(compliance_(framework|control|result|section)|web3_|misconfig_)`)
	for _, name := range jsonNames(reflect.TypeFor[FindingResponse]()) {
		if !group.MatchString(name) {
			continue
		}
		if !covered[name] {
			t.Errorf("%s is not in the table", name)
		}
		if v, sent := base[name]; sent {
			t.Errorf("%s is sent without a value: %v", name, v)
		}
	}
}
