package finding

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// countingFindings counts the batch reads of finding titles.
type countingFindings struct {
	*soloFindings
	reads int
}

func (r *countingFindings) GetByIDs(ctx context.Context, tenant shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	r.reads++
	return r.soloFindings.GetByIDs(ctx, tenant, ids)
}

type titledFinding struct {
	message string
	mutate  func(*vulnerability.Finding)
}

func approvalTitleFixture(t *testing.T, tenant shared.ID, build ...titledFinding) (*VulnerabilityService, *countingFindings, []*vulnerability.Approval) {
	t.Helper()
	repo := &countingFindings{soloFindings: &soloFindings{byID: map[shared.ID]*vulnerability.Finding{}}}
	var approvals []*vulnerability.Approval
	for _, b := range build {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, b.message)
		if err != nil {
			t.Fatalf("NewFinding: %v", err)
		}
		if b.mutate != nil {
			b.mutate(f)
		}
		repo.byID[f.ID()] = f
		approvals = append(approvals, vulnerability.NewApproval(tenant, f.ID(), shared.NewID(), "accepted", "note", nil))
	}
	return &VulnerabilityService{findingRepo: repo, logger: logger.NewNop()}, repo, approvals
}

// An approval names its finding like the finding page does: the title, else
// the rule name, else the message, else the CVE id. A finding without a
// title is never an empty name.
func TestApprovalFindingTitles_NameChain(t *testing.T) {
	tenant := shared.NewID()
	svc, _, approvals := approvalTitleFixture(t, tenant,
		titledFinding{message: "m", mutate: func(f *vulnerability.Finding) { f.SetTitle("Remote code execution") }},
		titledFinding{message: "m", mutate: func(f *vulnerability.Finding) { f.SetRuleName("sql-injection-in-query") }},
		titledFinding{message: "Hard-coded password in config"},
		titledFinding{message: "", mutate: func(f *vulnerability.Finding) { _ = f.SetClassification("CVE-2026-1234", nil, "", nil, nil) }},
	)
	got, err := svc.ApprovalFindingTitles(context.Background(), tenant.String(), approvals)
	if err != nil {
		t.Fatalf("titles: %v", err)
	}
	want := []string{"Remote code execution", "sql-injection-in-query", "Hard-coded password in config", "CVE-2026-1234"}
	for i, a := range approvals {
		if got[a.FindingID] != want[i] {
			t.Errorf("approval %d: got %q, want %q", i, got[a.FindingID], want[i])
		}
	}
}

// The name is one line and cut like the notice texts: a message can be long
// and span lines.
func TestApprovalFindingTitles_OneLineAndCut(t *testing.T) {
	tenant := shared.NewID()
	svc, _, approvals := approvalTitleFixture(t, tenant,
		titledFinding{message: "first line\n\n  second   line " + strings.Repeat("x", 400)})
	got, _ := svc.ApprovalFindingTitles(context.Background(), tenant.String(), approvals)
	name := got[approvals[0].FindingID]
	if strings.ContainsAny(name, "\n\r\t") || strings.Contains(name, "  ") {
		t.Fatalf("name is not one line: %q", name)
	}
	if !strings.HasPrefix(name, "first line second line ") || len(name) > 163 || !strings.HasSuffix(name, "...") {
		t.Fatalf("name is not cut: %d chars %q", len(name), name)
	}
}

// One read of the findings serves the whole page, and a finding of another
// organization gets no name.
func TestApprovalFindingTitles_OneReadAndTenantScope(t *testing.T) {
	tenant := shared.NewID()
	svc, repo, approvals := approvalTitleFixture(t, tenant,
		titledFinding{message: "a"},
		titledFinding{message: "b"},
	)
	other, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, "secret of another org")
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	repo.byID[other.ID()] = other
	// A finding of this organization that no listed approval names (it was
	// outside the caller's data scope, so the list left it out) gets no name.
	hidden, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, "outside the scope")
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	repo.byID[hidden.ID()] = hidden
	approvals = append(approvals, vulnerability.NewApproval(tenant, other.ID(), shared.NewID(), "accepted", "note", nil))
	got, _ := svc.ApprovalFindingTitles(context.Background(), tenant.String(), approvals)
	if repo.reads != 1 {
		t.Fatalf("%d reads, want 1", repo.reads)
	}
	if name, ok := got[other.ID()]; ok {
		t.Fatalf("another organization's finding was named: %q", name)
	}
	if name, ok := got[hidden.ID()]; ok {
		t.Fatalf("a finding no listed approval names was named: %q", name)
	}
}

const (
	secretURLMessage = "Connects with https://admin:Sup3rSecretPw@db.internal.example/app using token=abcdef1234567890abcdef"
	ghToken          = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// A message can carry a password or a token: the name leaves the server (API,
// bell, mail), so it is masked there, as the finding page masks it.
func TestApprovalFindingTitles_MessageSecretsMasked(t *testing.T) {
	tenant := shared.NewID()
	svc, _, approvals := approvalTitleFixture(t, tenant,
		titledFinding{message: secretURLMessage},
		// A token that would straddle the 160 character cut: masking comes first.
		titledFinding{message: strings.Repeat("x", 140) + " " + ghToken + " tail"},
	)
	got, _ := svc.ApprovalFindingTitles(context.Background(), tenant.String(), approvals)
	for i, a := range approvals {
		name := got[a.FindingID]
		for _, leaked := range []string{"Sup3rSecretPw", "abcdef1234567890abcdef", "ghp_ABCDEFGHIJ", "ghp_"} {
			if strings.Contains(name, leaked) {
				t.Fatalf("approval %d leaks %q: %q", i, leaked, name)
			}
		}
	}
	if !strings.Contains(got[approvals[0].FindingID], "Connects with") {
		t.Fatalf("the rest of the message was lost: %q", got[approvals[0].FindingID])
	}
}
