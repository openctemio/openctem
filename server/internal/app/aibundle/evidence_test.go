package aibundle

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// What a scanner recorded is masked, fenced, held to the ceiling again, and
// what is missing is said (docs/specs/ai-evidence.md).
func TestBuild_Evidence(t *testing.T) {
	tenantID := shared.NewID()
	ev := &aievidence.Evidence{
		Parts: []aievidence.Part{
			{Field: aipolicy.FieldFindingPackage, Text: "Package: left\nInstalled version: 1.0.0"},
			{Field: aipolicy.FieldFindingResponse, Text: "HTTP/1.1 200 OK\n\nanswer of 10.20.30.40 for ops@example.com", Cut: true},
		},
		Missing: []aievidence.Missing{{Field: aipolicy.FieldFindingRequest, Reason: aievidence.ReasonUnsafe}, {Field: aipolicy.FieldFindingOutput, Reason: aievidence.ReasonNone}},
		Others:  2,
	}
	build := func(source vulnerability.FindingSource, ceiling aipolicy.Class) *Bundle {
		t.Helper()
		b, err := NewBuilder(nil).Build(context.Background(), Input{TenantID: tenantID, Finding: newFinding(t, tenantID, source), Ceiling: ceiling,
			Policy: aimask.FullPolicy(), RunKey: key(t), Evidence: ev})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := build(vulnerability.FindingSourceDAST, aipolicy.ClassRestricted)
	if !containsField(b.FieldsSent, aipolicy.FieldFindingResponse) || !containsField(b.FieldsSent, aipolicy.FieldFindingPackage) || b.DataClass != aipolicy.ClassRestricted {
		t.Errorf("sent %v, class %s", b.FieldsSent, b.DataClass)
	}
	for _, leak := range []string{"10.20.30.40", "ops@"} {
		if strings.Contains(b.Text, leak) {
			t.Errorf("%q reached the bundle", leak)
		}
	}
	for _, want := range []string{"HTTP/1.1 200 OK", "Installed version: 1.0.0"} {
		if !strings.Contains(b.Text, want) {
			t.Errorf("%q is not in the bundle", want)
		}
	}
	facts := strings.Join(b.Facts, "\n")
	for _, want := range []string{"finding.http_response is a part of what is stored", "finding.http_request is not here: it could not be cleaned safely", "2 more requests and answers"} {
		if !strings.Contains(facts, want) {
			t.Errorf("no fact %q in:\n%s", want, facts)
		}
	}
	if containsField(b.FieldsWithheld, aipolicy.FieldFindingOutput) {
		t.Error("a field with nothing stored is called withheld")
	}

	// The ceiling holds even when evidence for a higher class is handed in.
	b = build(vulnerability.FindingSourceDAST, aipolicy.ClassInternal)
	if containsField(b.FieldsSent, aipolicy.FieldFindingResponse) || strings.Contains(b.Text, "200 OK") || !containsField(b.FieldsWithheld, aipolicy.FieldFindingResponse) {
		t.Errorf("above the ceiling: sent %v", b.FieldsSent)
	}
	// So does the rule for a leaked secret.
	if b = build(vulnerability.FindingSourceSecret, aipolicy.ClassRestricted); strings.Contains(b.Text, "200 OK") || containsField(b.FieldsSent, aipolicy.FieldFindingPackage) {
		t.Errorf("a secret finding sent %v", b.FieldsSent)
	}
	// Orders in the evidence hold the result back.
	ev.Suspicious = true
	if !build(vulnerability.FindingSourceDAST, aipolicy.ClassRestricted).InjectionSuspected {
		t.Error("orders in the evidence are not marked")
	}
}
