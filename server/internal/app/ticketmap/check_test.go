package ticketmap

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	ticketmapdom "github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The editor checks its unsaved spec: the problem list is computed from the
// same spec and metadata read as the field states, so a field the list shows
// as mapped is never reported unmapped (the stale-check defect), and nothing
// is stored.
func TestValidate_UnsavedSpecMatchesFieldStates(t *testing.T) {
	ctx := context.Background()
	tenant, intg := shared.NewID(), shared.NewID()
	repo := &fitRepo{}
	s := NewService(repo, fitTrackers{tenant: tenant, t: fitTracker{meta: projectScreen()}}, nil, nil, "https://console.example", logger.NewNop())
	view, _, err := s.CreateProfile(ctx, CreateProfileInput{TenantID: tenant, IntegrationID: intg, ObjectKind: ticketmapdom.ObjectFinding,
		ProjectKey: "SEC", IssueTypeID: "10100", IssueType: "Finding", Name: "SEC findings"})
	if err != nil {
		t.Fatal(err)
	}
	id := view.Profile.ID
	storedRows := len(repo.first.Spec.Fields)

	// The stored draft leaves the severity field unmapped.
	empty := ticketmapdom.Spec{Minimization: ticketmapdom.MinSummary, Fields: []ticketmapdom.Row{}}
	res, err := s.Validate(ctx, tenant, id, 0, &empty)
	if err != nil {
		t.Fatal(err)
	}
	if !hasIssue(res.Issues, "required_unmapped", "customfield_1") || stateOf(res.FieldStates, "customfield_1") != ticketmapdom.FieldNeedsYou {
		t.Fatalf("empty spec: severity needs a mapping: %+v", res)
	}

	// The editor maps it (unsaved): the check of that spec agrees at once.
	edited := empty
	edited.Fields = []ticketmapdom.Row{{ID: "sev", Source: ticketmapdom.Source{Kind: ticketmapdom.SourceAttr, Attr: "finding.severity"},
		Target: ticketmapdom.Target{FieldID: "customfield_1"}, Direction: ticketmapdom.DirOut,
		Transform: ticketmapdom.Transform{Kind: ticketmapdom.TransformValueMap, Map: map[string]string{
			"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}}}}
	res, err = s.Validate(ctx, tenant, id, 0, &edited)
	if err != nil {
		t.Fatal(err)
	}
	if hasIssue(res.Issues, "required_unmapped", "customfield_1") || stateOf(res.FieldStates, "customfield_1") != ticketmapdom.FieldMapped {
		t.Fatalf("mapped in the editor, still reported: %+v", res)
	}
	for _, st := range res.FieldStates {
		if (st.State == ticketmapdom.FieldNeedsYou) != hasIssue(res.Issues, "required_unmapped", st.FieldID) {
			t.Errorf("%s: state %s disagrees with the check", st.FieldID, st.State)
		}
	}
	if len(repo.first.Spec.Fields) != storedRows {
		t.Fatal("a check must not store the spec")
	}

	// A malformed spec is refused.
	if _, err := s.Validate(ctx, tenant, id, 0, &ticketmapdom.Spec{Minimization: "bogus"}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("bad spec: %v", err)
	}
	// Another tenant cannot check this profile, with or without a spec.
	if _, err := s.Validate(ctx, shared.NewID(), id, 0, &edited); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant: %v", err)
	}
	if _, err := s.Validate(ctx, shared.NewID(), id, 0, nil); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant: %v", err)
	}
}

func hasIssue(issues []ticketmapdom.Issue, code, field string) bool {
	for _, i := range issues {
		if i.Code == code && i.FieldID == field {
			return true
		}
	}
	return false
}

func stateOf(states []ticketmapdom.FieldState, field string) string {
	for _, s := range states {
		if s.FieldID == field {
			return s.State
		}
	}
	return ""
}

// countTracker counts metadata reads.
type countTracker struct {
	Tracker
	meta  *ticketmapdom.ProjectMeta
	calls *int
}

func (c countTracker) ProjectMeta(context.Context, string, string, string) (*ticketmapdom.ProjectMeta, error) {
	*c.calls++
	return c.meta, nil
}

// The editor checks after every edit: those checks reuse one metadata read
// for a short time, per tenant and profile. A check of a stored version
// still reads the tracker.
func TestValidate_UnsavedChecksShareMetadata(t *testing.T) {
	ctx := context.Background()
	tenant, intg := shared.NewID(), shared.NewID()
	calls := 0
	repo := &fitRepo{}
	s := NewService(repo, fitTrackers{tenant: tenant, t: countTracker{meta: projectScreen(), calls: &calls}}, nil, nil, "https://console.example", logger.NewNop())
	view, _, err := s.CreateProfile(ctx, CreateProfileInput{TenantID: tenant, IntegrationID: intg, ObjectKind: ticketmapdom.ObjectFinding,
		ProjectKey: "SEC", IssueTypeID: "10100", IssueType: "Finding", Name: "SEC findings"})
	if err != nil {
		t.Fatal(err)
	}
	spec := ticketmapdom.Spec{Minimization: ticketmapdom.MinSummary, Fields: []ticketmapdom.Row{}}
	before := calls
	for range 3 {
		if _, err := s.Validate(ctx, tenant, view.Profile.ID, 0, &spec); err != nil {
			t.Fatal(err)
		}
	}
	if calls-before != 1 {
		t.Fatalf("3 unsaved checks read the tracker %d times", calls-before)
	}
	if _, err := s.Validate(ctx, tenant, view.Profile.ID, 0, nil); err != nil {
		t.Fatal(err)
	}
	if calls-before != 2 {
		t.Fatalf("a stored-version check reads the tracker: %d", calls-before)
	}
	if _, err := s.Validate(ctx, shared.NewID(), view.Profile.ID, 0, &spec); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant check with a warm cache: %v", err)
	}
}
