package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type noDeletedComments struct{ feedActivityRepo }

func (noDeletedComments) DeletedCommentIDs(context.Context, shared.ID, shared.ID, []string) (map[string]bool, error) {
	return map[string]bool{}, nil
}

type fakeLabels struct {
	vialabel.Reader
	views map[shared.ID]vialabel.View
	err   error
}

func (f fakeLabels) LabelsOf(context.Context, shared.ID, shared.FindingViewer, vialabel.Record, []shared.ID) (map[shared.ID]vialabel.View, error) {
	return f.views, f.err
}

// The timeline names the agent on its entries, old ones included, and on
// nobody else's; without the labels it is refused.
func TestListActivities_ShowsTheLabel(t *testing.T) {
	tenant, person := shared.NewID(), shared.NewID()
	f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityLow, "x")
	if err != nil {
		t.Fatal(err)
	}
	entry := func(src vulnerability.ActivitySource, meta map[string]any) *vulnerability.FindingActivity {
		a, err := vulnerability.NewFindingActivity(tenant, f.ID(), vulnerability.ActivityAssigned, &person, vulnerability.ActorTypeUser, nil, src, meta)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	labeled := entry(vulnerability.SourceMCP, map[string]any{"client_name": "what it called itself"})
	acts := []*vulnerability.FindingActivity{
		labeled,
		entry(vulnerability.SourceMCP, map[string]any{"client_name": "Old Assistant"}),
		entry("ai_agent", map[string]any{"ai": map[string]any{"ai_agent_name": "Old Helper"}}),
		entry(vulnerability.SourceUI, nil),
	}
	log := logger.NewNop()
	findings := feedFindingRepo{f: f}
	vuln := finding.NewVulnerabilityService(nil, findings, log)
	list := func(l vialabel.Reader) (int, []FindingActivityResponse) {
		h := NewFindingActivityHandler(activity.NewFindingActivityService(noDeletedComments{feedActivityRepo{acts: acts}}, findings, log), vuln, log)
		h.SetViaLabels(l)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		req.SetPathValue("id", f.ID().String())
		ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenant.String())
		w := httptest.NewRecorder()
		h.ListActivities(w, req.WithContext(context.WithValue(ctx, middleware.IsAdminKey, true)))
		var body struct {
			Data []FindingActivityResponse `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body.Data
	}
	code, got := list(fakeLabels{views: map[shared.ID]vialabel.View{labeled.ID(): {ID: shared.NewID(), Kind: vialabel.KindConnected,
		Name: "Desk Assistant", Publisher: "assistant.example", Verified: true, Person: &vialabel.Person{ID: person, Name: "Example Person"}}}})
	if code != http.StatusOK || len(got) != 4 {
		t.Fatalf("%d with %d entries", code, len(got))
	}
	if v := got[0].Via; v == nil || v.Name != "Desk Assistant" || v.Publisher != "assistant.example" || v.Verified == nil || !*v.Verified ||
		v.Person == nil || v.Person.Name != "Example Person" {
		t.Errorf("labeled entry: %+v", v)
	}
	if v := got[1].Via; v == nil || v.Name != "Old Assistant" || v.Verified != nil || v.ID != "" || v.Person == nil || v.Person.ID != person.String() {
		t.Errorf("an application's entry from before labels: %+v", v)
	}
	if v := got[2].Via; v == nil || v.Kind != "ai_agent" || v.Name != "Old Helper" {
		t.Errorf("an AI agent's entry from before labels: %+v", v)
	}
	if got[3].Via != nil {
		t.Errorf("a person's entry names an agent: %+v", got[3].Via)
	}
	if code, _ := list(fakeLabels{err: errors.New("db down")}); code != http.StatusServiceUnavailable {
		t.Errorf("without the labels: %d, want 503", code)
	}
}

// A campaign client does not learn which agents the team uses.
func TestClientSafeActivity_HidesTheLabel(t *testing.T) {
	if got := clientSafeActivity(FindingActivityResponse{ActivityType: "comment_added", Via: &ViaResponse{Name: "Desk Assistant"}}); got.Via != nil {
		t.Errorf("client sees %+v", got.Via)
	}
}

// A page is served with its labels or not at all, and the refusal says why.
func TestAttachVias(t *testing.T) {
	labeled, plain := shared.NewID(), shared.NewID()
	run := func(l vialabel.Reader) (*httptest.ResponseRecorder, []ApprovalResponse, bool) {
		page := []ApprovalResponse{{ID: labeled.String()}, {ID: plain.String()}}
		w := httptest.NewRecorder()
		h := &VulnerabilityHandler{labels: l, logger: logger.NewNop()}
		ok := h.attachApprovalVias(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil), shared.NewID().String(), page)
		return w, page, ok
	}
	_, page, ok := run(fakeLabels{views: map[shared.ID]vialabel.View{labeled: {ID: shared.NewID(), Name: "Desk Assistant"}}})
	if !ok || page[0].Via == nil || page[0].Via.Name != "Desk Assistant" || page[1].Via != nil {
		t.Errorf("page %+v, %v", page, ok)
	}
	w, _, ok := run(fakeLabels{err: errors.New("db down")})
	if ok || w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "VIA_LABELS_UNAVAILABLE") || strings.Contains(w.Body.String(), "db down") {
		t.Errorf("without labels: %v %d %s", ok, w.Code, w.Body.String())
	}
}
