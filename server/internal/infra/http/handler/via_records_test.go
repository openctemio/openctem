package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Every labeled record that a person can read says who wrote it. A record
// kind without a response here is listed with the reason.
func TestVia_EveryLabeledRecordShowsIt(t *testing.T) {
	shown := map[vialabel.Record]any{
		vialabel.RecordFindingActivity:     FindingActivityResponse{},
		vialabel.RecordFindingComment:      FindingCommentResponse{},
		vialabel.RecordFindingApproval:     ApprovalResponse{},
		vialabel.RecordFindingRetest:       FindingRetestResponse{},
		vialabel.RecordPentestRetest:       FindingRetestResponse{},
		vialabel.RecordRemediationTask:     RemediationTaskResponse{},
		vialabel.RecordRemediationEvent:    RemediationTaskEventResponse{},
		vialabel.RecordScanRun:             RunResponse{},
		vialabel.RecordSeverityRequest:     SeverityRequestResponse{},
		vialabel.RecordScanApprovalRequest: ScanApprovalRequestResponse{},
		vialabel.RecordAssetStateChange:    StateChangeResponse{},
	}
	notYet := map[vialabel.Record]string{
		vialabel.RecordNotification:       "a campaign's client gets notifications too: needs a check of the reader",
		vialabel.RecordFindingAIResult:    "its comment names the agent; ai_check names nobody",
		vialabel.RecordNotificationOutbox: "never returned by the API; the message says it in words",
	}
	for _, r := range vialabel.Records {
		resp, ok := shown[r]
		if !ok {
			if notYet[r] == "" {
				t.Errorf("%s is neither shown nor listed with a reason", r)
			}
			continue
		}
		f, ok := reflect.TypeOf(resp).FieldByName("Via")
		if !ok || f.Type != reflect.TypeOf((*ViaResponse)(nil)) || f.Tag.Get("json") != "via,omitempty" {
			t.Errorf("%s: %T has no via field", r, resp)
		}
	}
}

// recordLabels answers one label per record kind.
type recordLabels struct {
	vialabel.Reader
	views map[vialabel.Record]map[shared.ID]vialabel.View
	// viewer receives who reads.
	viewer *shared.FindingViewer
}

func (l recordLabels) LabelsOf(_ context.Context, _ shared.ID, v shared.FindingViewer, r vialabel.Record, _ []shared.ID) (map[shared.ID]vialabel.View, error) {
	if l.viewer != nil {
		*l.viewer = v
	}
	return l.views[r], nil
}

// A finding's retests, automated and by hand, name the agent that asked.
func TestFindingRetests_NameWhoAsked(t *testing.T) {
	auto, manual := shared.NewID(), shared.NewID()
	h := &FindingRetestHandler{logger: logger.NewNop()}
	h.SetViaLabels(recordLabels{views: map[vialabel.Record]map[shared.ID]vialabel.View{
		vialabel.RecordFindingRetest: {auto: {ID: shared.NewID(), Name: "Desk Assistant"}},
		vialabel.RecordPentestRetest: {manual: {ID: shared.NewID(), Name: "Report helper"}},
	}})
	page := []FindingRetestResponse{{ID: auto.String()}, {ID: manual.String()}}
	if !h.attachVias(httptest.NewRecorder(), memberRequest(), shared.NewID().String(), page[:1], page[1:]) ||
		page[0].Via == nil || page[0].Via.Name != "Desk Assistant" || page[1].Via == nil || page[1].Via.Name != "Report helper" {
		t.Errorf("retests: %+v", page)
	}
}

// The reader is told who reads, from the session: it hides the agents from a
// campaign's client.
func TestViasOf_SaysWhoReads(t *testing.T) {
	person, id := shared.NewID(), shared.NewID()
	for _, admin := range []bool{false, true} {
		var got shared.FindingViewer
		ctx := context.WithValue(context.WithValue(context.Background(), middleware.UserIDKey, person.String()), middleware.IsAdminKey, admin)
		if _, err := viasOf(ctx, recordLabels{viewer: &got}, shared.NewID().String(), vialabel.RecordFindingApproval, []shared.ID{id}); err != nil {
			t.Fatal(err)
		}
		if got != (shared.FindingViewer{UserID: person, Admin: admin}) {
			t.Errorf("viewer %+v", got)
		}
	}
}

// failingLabels cannot be read.
type failingLabels struct{ vialabel.Reader }

func (failingLabels) LabelsOf(context.Context, shared.ID, shared.FindingViewer, vialabel.Record, []shared.ID) (map[shared.ID]vialabel.View, error) {
	return nil, errors.New("db down")
}

// memberRequest is a request of a signed-in member.
func memberRequest() *http.Request {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, shared.NewID().String())
	return httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
}

// A pending severity change names the agent that asked, or is refused.
func TestSeverityRequest_NamesWhoAsked(t *testing.T) {
	id := shared.NewID()
	labels := recordLabels{views: map[vialabel.Record]map[shared.ID]vialabel.View{
		vialabel.RecordSeverityRequest: {id: {ID: shared.NewID(), Name: "Desk Assistant"}},
	}}
	q := &SeverityRequestResponse{ID: id.String()}
	if err := labelSeverityRequest(context.Background(), labels, shared.NewID().String(), q); err != nil || q.Via == nil || q.Via.Name != "Desk Assistant" {
		t.Errorf("%+v, %v", q.Via, err)
	}
	if err := labelSeverityRequest(context.Background(), failingLabels{}, shared.NewID().String(), q); err == nil {
		t.Error("unreadable labels pass")
	}
	if err := labelSeverityRequest(context.Background(), failingLabels{}, shared.NewID().String(), nil); err != nil {
		t.Errorf("no request: %v", err)
	}
}

// A scan approval request names the agent that asked. When that cannot be
// read, neither the list nor a decision goes on.
func TestScanApproval_NamesWhoAsked(t *testing.T) {
	asked, person := shared.NewID(), shared.NewID()
	h := &ScanApprovalHandler{logger: logger.NewNop()}
	h.SetViaLabels(recordLabels{views: map[vialabel.Record]map[shared.ID]vialabel.View{
		vialabel.RecordScanApprovalRequest: {asked: {ID: shared.NewID(), Name: "Desk Assistant"}},
	}})
	page := []*ScanApprovalRequestResponse{{ID: asked.String()}, {ID: person.String()}}
	if !h.attachVias(httptest.NewRecorder(), memberRequest(), page) || page[0].Via == nil || page[0].Via.Name != "Desk Assistant" || page[1].Via != nil {
		t.Errorf("list: %+v, %+v", page[0].Via, page[1].Via)
	}
	h.SetViaLabels(failingLabels{})
	w := httptest.NewRecorder()
	if _, ok := h.labelOf(w, memberRequest(), asked); ok || w.Code != http.StatusServiceUnavailable {
		t.Errorf("unreadable label: %v, %d", ok, w.Code)
	}
}

// The answer to a request that creates a record names the caller's own agent.
func TestOwnVia(t *testing.T) {
	r := memberRequest()
	if v := ownVia(r); v != nil {
		t.Errorf("a person's session: %+v", v)
	}
	person := shared.NewID()
	l := vialabel.Connected(shared.NewID(), person, "https://agent.example/client", "Desk Assistant")
	v := ownVia(r.WithContext(vialabel.With(r.Context(), l)))
	if v == nil || v.Name != "Desk Assistant" || v.Publisher != "agent.example" || v.Verified == nil || !*v.Verified || v.Person == nil || v.Person.ID != person.String() {
		t.Errorf("own label: %+v", v)
	}
}

// contributors answers the agents of each finding, or fails.
type contributors struct {
	vialabel.Reader
	list map[shared.ID][]vialabel.Contributor
}

func (c contributors) ContributorsOf(context.Context, shared.ID, shared.FindingViewer, []shared.ID) (map[shared.ID][]vialabel.Contributor, error) {
	if c.list == nil {
		return nil, errors.New("db down")
	}
	return c.list, nil
}

// An exported finding names the AI agents that worked on it; a name that
// starts like a formula is defused; unreadable labels are an error.
func TestFindingExport_NamesTheContributors(t *testing.T) {
	id := shared.NewID()
	names, err := aiAgentNames(context.Background(), contributors{list: map[shared.ID][]vialabel.Contributor{id: {
		{View: vialabel.View{Name: "=Desk Assistant", Publisher: "assistant.example", Verified: true}}, {View: vialabel.View{Name: "Helper"}},
	}}}, shared.NewID().String(), []shared.ID{id})
	if err != nil || len(names[id]) != 2 {
		t.Fatalf("%v, %v", names, err)
	}
	cells := FindingExportRow{Via: names[id]}.csvCells()
	if got, want := cells[slices.Index(findingExportColumns, "via")], "'=Desk Assistant (assistant.example);Helper (not verified)"; got != want {
		t.Errorf("via: %q, want %q", got, want)
	}
	if _, err := aiAgentNames(context.Background(), contributors{}, shared.NewID().String(), []shared.ID{id}); !errors.Is(err, errViaLabelsUnread) {
		t.Errorf("unreadable labels: %v", err)
	}
}
