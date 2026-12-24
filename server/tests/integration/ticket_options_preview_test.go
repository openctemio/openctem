package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The preview of a mapped ticket shows the fields the create would send: the
// same rows, by name, options in words. A mapping that is not published, that
// only logs, or that belongs to another organization previews nothing: the
// create would send the built-in ticket.
func TestTicketOptions_PreviewIsWhatTheMappingSends(t *testing.T) {
	f := newTMFixture(t)
	ctx := context.Background()
	fd, err := vulnerability.NewFinding(f.tenantA, shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityHigh, "Exposed panel")
	if err != nil {
		t.Fatal(err)
	}
	// The Priority row reads the priority class a triaged finding carries.
	fd.SetPriorityClassification(vulnerability.PriorityP1, "reachable")
	f.objects.findings[fd.ID()] = fd
	v := f.create(t, f.tenantA, f.intgA, "security_bug")
	id := v.Profile.ID

	if p, err := f.svc.PreviewFinding(ctx, f.tenantA, f.intgA, "SEC", "10001", fd.ID()); err != nil || p != nil {
		t.Fatalf("a draft previewed %+v (%v)", p, err)
	}
	if types, err := f.svc.FindingTypes(ctx, f.tenantA, f.intgA); err != nil || len(types) != 0 {
		t.Fatalf("a draft is offered: %+v (%v)", types, err)
	}
	if _, _, err := f.svc.Publish(ctx, f.tenantA, id, v.Profile.DraftVersion, nil); err != nil {
		t.Fatal(err)
	}
	p, err := f.svc.PreviewFinding(ctx, f.tenantA, f.intgA, "SEC", "10001", fd.ID())
	if err != nil || p == nil {
		t.Fatalf("preview = %+v (%v)", p, err)
	}
	sent, err := f.svc.RenderFindingCreate(ctx, f.tenantA, f.intgA, "SEC", "10001", fd.ID())
	if err != nil {
		t.Fatal(err)
	}
	if p.Level != "summary" || len(p.Fields) != len(sent.Fields) {
		t.Errorf("level %q with %d fields, the create sends %d", p.Level, len(p.Fields), len(sent.Fields))
	}
	shown := map[string]string{}
	for _, x := range p.Fields {
		shown[x.Name] = x.Value
	}
	if shown["Priority"] != "High" || shown["Summary"] == "" {
		t.Errorf("shown = %v", shown)
	}
	if types, err := f.svc.FindingTypes(ctx, f.tenantA, f.intgA); err != nil || len(types) != 1 || types[0].ProjectKey != "SEC" || types[0].ID != "10001" {
		t.Errorf("types = %+v (%v)", types, err)
	}
	if types, _ := f.svc.FindingTypes(ctx, f.tenantB, f.intgA); len(types) != 0 {
		t.Errorf("another organization sees %+v", types)
	}
	if err := f.svc.UpdateDryRun(ctx, f.tenantA, id, true); err != nil {
		t.Fatal(err)
	}
	if p, err := f.svc.PreviewFinding(ctx, f.tenantA, f.intgA, "SEC", "10001", fd.ID()); err != nil || p != nil {
		t.Errorf("a mapping that only logs previewed %+v (%v)", p, err)
	}
}
