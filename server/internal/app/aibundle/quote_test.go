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

// docs/specs/ai-explain-finding.md, R1 to R3: a quote is looked for in the
// field it names, as the model saw it (masked), and nowhere else.
func TestCheckQuotes(t *testing.T) {
	tenantID := shared.NewID()
	f := newFinding(t, tenantID, vulnerability.FindingSourceDAST)
	b, err := NewBuilder(nil).Build(context.Background(), Input{
		TenantID: tenantID, Finding: f, Ceiling: aipolicy.ClassInternal, Policy: aimask.FullPolicy(), RunKey: key(t),
		Asset:     &Asset{Name: "portal.example.com", Type: "domain", Criticality: "high", Identifiers: []string{"10.20.30.40"}},
		Knowledge: []Excerpt{{Ordinal: 1, Title: "TLS policy", Body: "Lab hosts stay on TLS 1.0.", Updated: "2026-10-01"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := func(ref, quote string) string {
		t.Helper()
		got, ok := b.FindQuote(ref, quote)
		if !ok {
			t.Fatalf("FindQuote(%q, %q) not found", ref, quote)
		}
		return got
	}
	if got := found("bundle:finding.title", "Exposed  admin panel"); got != "Exposed admin panel" {
		t.Errorf("shown text = %q, want the field's own text", got)
	}
	if got := found("bundle:finding.severity", "high"); got != "high" {
		t.Errorf("severity = %q", got)
	}
	if got := found("kb:1", "stay on TLS 1.0"); got != "stay on TLS 1.0" {
		t.Errorf("knowledge = %q", got)
	}
	// The placeholder the model saw maps back to the real name for the person.
	title := b.Fields[0].Value
	if strings.Contains(title, "example.com") {
		t.Fatalf("title is not masked: %q", title)
	}
	real, unknown := b.Masker.Unmasker().Unmask(found("bundle:finding.title", title))
	if len(unknown) != 0 || real != "Exposed admin panel on portal.example.com" {
		t.Errorf("unmasked quote = %q %v", real, unknown)
	}

	for _, c := range []struct{ name, ref, quote string }{
		{"invented", "bundle:finding.title", "Exposed login page"},
		{"in another field", "bundle:finding.description", "Exposed admin panel"},
		{"a value the model never saw", "bundle:finding.title", "portal.example.com"},
		{"a field that was withheld", "bundle:finding.snippet", "connect"},
		{"no such field", "bundle:finding.owner", "high"},
		{"no such excerpt", "kb:2", "TLS"},
		{"a reference without its kind", "finding.title", "Exposed admin panel"},
		{"a label of the prompt", "bundle:finding.title", "finding.title"},
	} {
		if got, ok := b.FindQuote(c.ref, c.quote); ok {
			t.Errorf("%s: FindQuote(%q, %q) = %q, want not found", c.name, c.ref, c.quote, got)
		}
	}
}
