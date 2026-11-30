package bountyprogram

import (
	"context"
	"errors"
	"testing"

	bp "github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A program's entries take effect with no scope approver, so a program may
// cover public internet targets only. Every path a person takes (preview,
// import, re-import, acceptance of synced terms) refuses a private, internal
// or reserved target with a 400 and creates nothing; public programs and
// other tenants are unaffected.
func TestProgramEntries_RefuseNonPublic(t *testing.T) {
	ctx := context.Background()
	repo := newFakeRepo()
	tenant, other, user := shared.NewID(), shared.NewID(), shared.NewID()
	svc := NewService(repo, fullData(false), nil)
	refused := func(err error) bool {
		var de *shared.DomainError
		return errors.Is(err, shared.ErrValidation) && errors.As(err, &de) && de.Code == bp.CodeTargetNotPublic
	}

	for _, scopeText := range []string{
		"10.0.0.0/8\n", "192.168.1.0/24\n", "172.16.5.5\n", "100.64.0.0/10\n", "fd00::/8\n",
		"127.0.0.1\n", "169.254.169.254\n", "0.0.0.0/0\n", "https://10.0.0.5/admin\n", "db.internal\n",
		"*.acme.example\n10.0.0.5\n", // one private item refuses the whole paste
	} {
		in := input()
		in.ScopeText = scopeText
		if _, err := svc.Preview(ctx, tenant, in, nil); !refused(err) {
			t.Fatalf("preview of %q: %v, want the not-public refusal", scopeText, err)
		}
		in.AcceptTermsSHA256 = bp.NewTerms(in.ProgramURL, in.Rules.Normalize(), mustParse(t, scopeText)).SHA256()
		if _, _, err := svc.Import(ctx, tenant, user, in); !refused(err) {
			t.Fatalf("import of %q: %v, want the not-public refusal", scopeText, err)
		}
	}
	if es, _ := repo.TenantEntries(ctx, tenant); len(es) != 0 {
		t.Fatalf("a refused import created %d entries", len(es))
	}

	// Out-of-scope private items are program exclusions: they only take
	// targets out, so they are kept.
	in := input()
	in.ScopeText = "*.acme.example\n203.0.113.0/24\n-10.0.0.0/8\n"
	pv, err := svc.Preview(ctx, tenant, in, nil)
	if err != nil {
		t.Fatalf("public program with a private exclusion: %v", err)
	}
	in.AcceptTermsSHA256 = pv.TermsSHA256
	p, _, err := svc.Import(ctx, tenant, user, in)
	if err != nil {
		t.Fatal(err)
	}
	if es, _ := repo.Entries(ctx, tenant, p.ID); len(es) != 2 {
		t.Fatalf("public entries: %d, want 2", len(es))
	}

	// A re-import that adds a private range is refused; the program keeps
	// its entries.
	re := input()
	re.ScopeText = "*.acme.example\n203.0.113.0/24\n192.168.0.0/16\n"
	re.AcceptTermsSHA256 = bp.NewTerms(re.ProgramURL, re.Rules.Normalize(), mustParse(t, re.ScopeText)).SHA256()
	if _, _, err := svc.Reimport(ctx, tenant, user, p.ID, re); !refused(err) {
		t.Fatalf("re-import: %v, want the not-public refusal", err)
	}
	if es, _ := repo.Entries(ctx, tenant, p.ID); len(es) != 2 {
		t.Fatalf("after a refused re-import: %d entries", len(es))
	}

	// Synced terms that add a private range: the pending preview marks the
	// entry refused, and accepting them is refused.
	items := mustParse(t, "*.acme.example\n203.0.113.0/24\n10.1.0.0/16\n")
	terms := bp.NewTerms(p.ProgramURL, p.Rules, items).WithText(p.TermsText).SHA256()
	p.Pending = &bp.PendingTerms{TermsSHA256: terms, Items: items}
	ppv, err := svc.Pending(ctx, tenant, user, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var marked bool
	for _, e := range ppv.Entries {
		if e.Pattern == "10.1.0.0/16" {
			marked = e.Status == PlanRefused && e.Code == bp.CodeTargetNotPublic
		}
	}
	if !marked {
		t.Fatalf("pending preview entries: %+v", ppv.Entries)
	}
	if _, _, err := svc.Accept(ctx, tenant, user, p.ID, terms); !refused(err) {
		t.Fatalf("accept: %v, want the not-public refusal", err)
	}
	if es, _ := repo.Entries(ctx, tenant, p.ID); len(es) != 2 {
		t.Fatalf("after a refused acceptance: %d entries", len(es))
	}

	// Another tenant: a public import works, and this tenant's program is
	// not found there.
	pub := input()
	opv, err := svc.Preview(ctx, other, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	pub.AcceptTermsSHA256 = opv.TermsSHA256
	if _, _, err := svc.Import(ctx, other, user, pub); err != nil {
		t.Fatalf("another tenant's public import: %v", err)
	}
	if _, _, err := svc.Reimport(ctx, other, user, p.ID, re); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant re-import: %v, want not found", err)
	}
}

func mustParse(t *testing.T, text string) []bp.Item {
	t.Helper()
	items, err := bp.ParseScope(text)
	if err != nil {
		t.Fatal(err)
	}
	return items
}
