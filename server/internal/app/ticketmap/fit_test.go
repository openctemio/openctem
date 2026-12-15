package ticketmap

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	ticketmapdom "github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fitTracker serves one create screen; it never calls a real tracker.
type fitTracker struct {
	Tracker
	meta *ticketmapdom.ProjectMeta
}

func (f fitTracker) ProjectMeta(context.Context, string, string, string) (*ticketmapdom.ProjectMeta, error) {
	return f.meta, nil
}

// fitTrackers opens the tracker only for its own tenant's integration.
type fitTrackers struct {
	tenant shared.ID
	t      Tracker
}

func (r fitTrackers) ForIntegration(_ context.Context, tenantID, _ shared.ID) (Tracker, error) {
	if tenantID != r.tenant {
		return nil, shared.ErrNotFound
	}
	return r.t, nil
}

// fitRepo keeps the profile CreateProfile stores.
type fitRepo struct {
	ticketmapdom.Repository
	profile *ticketmapdom.Profile
	first   *ticketmapdom.Version
}

func (r *fitRepo) CreateProfile(_ context.Context, p *ticketmapdom.Profile, v *ticketmapdom.Version) error {
	p.DraftVersion = v.Version
	r.profile, r.first = p, v
	return nil
}

func (r *fitRepo) GetProfile(_ context.Context, tenantID, id shared.ID) (*ticketmapdom.Profile, error) {
	if r.profile == nil || r.profile.TenantID != tenantID || r.profile.ID != id {
		return nil, shared.ErrNotFound
	}
	return r.profile, nil
}

func (r *fitRepo) GetVersion(_ context.Context, tenantID, _ shared.ID, _ int) (*ticketmapdom.Version, error) {
	if r.first == nil || r.first.TenantID != tenantID {
		return nil, shared.ErrNotFound
	}
	return r.first, nil
}

func projectScreen() *ticketmapdom.ProjectMeta {
	return &ticketmapdom.ProjectMeta{
		ProjectKey: "SEC", IssueTypeID: "10100", IssueType: "Finding",
		Fields: []ticketmapdom.FieldMeta{
			{ID: "summary", Name: "Summary", Required: true, Schema: ticketmapdom.FieldSchema{Type: "string", System: "summary"}},
			{ID: "description", Name: "Description", Schema: ticketmapdom.FieldSchema{Type: "string", System: "description"}},
			{ID: "customfield_1", Name: "Mức độ", Required: true, Schema: ticketmapdom.FieldSchema{Type: "option"}, AllowedValues: []ticketmapdom.AllowedValue{
				{ID: "1", Name: "Critical"}, {ID: "2", Name: "High"}, {ID: "3", Name: "Medium"}, {ID: "4", Name: "Low"}, {ID: "5", Name: "Info"}}},
			{ID: "customfield_2", Name: "Affected system", Required: true, Schema: ticketmapdom.FieldSchema{Type: "string"}},
			{ID: "customfield_3", Name: "Target Environment", Required: true, Schema: ticketmapdom.FieldSchema{Type: "string"}},
		},
	}
}

func TestCreateProfile_FromPresetFitsTheCreateScreen(t *testing.T) {
	ctx := context.Background()
	tenant, intg := shared.NewID(), shared.NewID()
	repo := &fitRepo{}
	s := NewService(repo, fitTrackers{tenant: tenant, t: fitTracker{meta: projectScreen()}}, nil, nil, "https://console.example", logger.NewNop())

	view, issues, err := s.CreateProfile(ctx, CreateProfileInput{TenantID: tenant, IntegrationID: intg, ObjectKind: ticketmapdom.ObjectFinding,
		ProjectKey: "SEC", IssueTypeID: "10100", IssueType: "Finding", Name: "SEC findings", Preset: "security_bug"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	var errs []ticketmapdom.Issue
	for _, i := range issues {
		got[i.Code]++
		if i.Severity == ticketmapdom.IssueError {
			errs = append(errs, i)
		}
	}
	if got["row_left_out"] != 4 {
		t.Errorf("want priority, labels, due date and assignee left out: %v", got)
	}
	if got["unknown_field"] != 0 {
		t.Errorf("a left-out row must not stay an unknown_field error: %+v", errs)
	}
	if len(errs) != 1 || errs[0].Code != "required_unmapped" || errs[0].FieldID != "customfield_3" {
		t.Fatalf("only the field nothing matches stays an error, got %+v", errs)
	}
	stored := repo.first.Spec
	if len(stored.Fields) != len(view.Draft.Spec.Fields) {
		t.Fatalf("returned and stored drafts differ")
	}
	marked := 0
	for _, r := range stored.Fields {
		if r.Suggested {
			marked++
		}
	}
	if marked != 2 {
		t.Errorf("want severity and asset filled and marked suggested, got %d: %+v", marked, stored.Fields)
	}
	if !strings.Contains(repo.first.Note, "left out") || !strings.Contains(repo.first.Note, "priority") {
		t.Errorf("history note: %q", repo.first.Note)
	}

	// Suggest fits the editor's unsaved spec the same way, saving nothing.
	p, _ := ticketmapdom.PresetByID(ticketmapdom.ObjectFinding, "security_bug")
	res, err := s.Suggest(ctx, tenant, view.Profile.ID, &p.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Notes) != 4 || len(res.Spec.Fields) != len(stored.Fields) {
		t.Fatalf("suggest: %d notes, %d rows", len(res.Notes), len(res.Spec.Fields))
	}
	// Another tenant cannot fit this profile.
	if _, err := s.Suggest(ctx, shared.NewID(), view.Profile.ID, nil); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant suggest: %v", err)
	}
	// A malformed spec is refused, not fitted.
	bad := ticketmapdom.Spec{Minimization: "bogus"}
	if _, err := s.Suggest(ctx, tenant, view.Profile.ID, &bad); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("bad spec: %v", err)
	}
}

// Without a preset the first draft stays empty: nothing is filled in.
func TestCreateProfile_EmptyStaysEmpty(t *testing.T) {
	tenant := shared.NewID()
	repo := &fitRepo{}
	s := NewService(repo, fitTrackers{tenant: tenant, t: fitTracker{meta: projectScreen()}}, nil, nil, "", logger.NewNop())
	_, _, err := s.CreateProfile(context.Background(), CreateProfileInput{TenantID: tenant, IntegrationID: shared.NewID(),
		ObjectKind: ticketmapdom.ObjectFinding, ProjectKey: "SEC", IssueTypeID: "10100", Name: "empty"})
	if err != nil {
		t.Fatal(err)
	}
	if len(repo.first.Spec.Fields) != 0 || repo.first.Note != "created" {
		t.Fatalf("%+v %q", repo.first.Spec.Fields, repo.first.Note)
	}
}
