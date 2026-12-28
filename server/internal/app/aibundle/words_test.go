package aibundle

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestBuild_ScannerWords(t *testing.T) {
	tenantID := shared.NewID()
	f, err := vulnerability.NewFinding(tenantID, shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh,
		"The value from 192.0.2.7 goes into the query.")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("sql-format")
	f.SetRemediation(&vulnerability.FindingRemediation{Recommendation: "Bind the value.", FromRule: true})
	policy := aimask.FullPolicy()
	policy.IPs = false
	build := func(ceiling aipolicy.Class) *Bundle {
		t.Helper()
		b, err := NewBuilder(nil).Build(context.Background(), Input{TenantID: tenantID, Finding: f, Ceiling: ceiling, Policy: policy, RunKey: key(t)})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := build(aipolicy.ClassRestricted)
	if !strings.Contains(b.Text, "goes into the query") || !strings.Contains(b.Text, "Bind the value.") {
		t.Fatalf("the scanner's words are missing:\n%s", b.Text)
	}
	if strings.Contains(b.Text, "192.0.2.7") {
		t.Fatal("the message is restricted: every class is masked in it")
	}
	b = build(aipolicy.ClassInternal)
	if strings.Contains(b.Text, "goes into the query") || !containsField(b.FieldsWithheld, aipolicy.FieldFindingMessage) {
		t.Fatalf("the message was not withheld:\n%s", b.Text)
	}
}
