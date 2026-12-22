package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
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
	}
	notYet := map[vialabel.Record]string{
		vialabel.RecordNotification:       "a campaign's client gets notifications too: needs a check of the reader",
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

type readAccess struct {
	access finding.FindingReadAccess
	err    error
}

func (a readAccess) AuthorizeFindingRead(context.Context, string, string, string, bool) (*vulnerability.Finding, finding.FindingReadAccess, error) {
	return nil, a.access, a.err
}

// recordLabels answers one label per record kind.
type recordLabels struct {
	vialabel.Reader
	views map[vialabel.Record]map[shared.ID]vialabel.View
}

func (l recordLabels) LabelsOf(_ context.Context, _ shared.ID, r vialabel.Record, _ []shared.ID) (map[shared.ID]vialabel.View, error) {
	return l.views[r], nil
}

// A finding's retests name the agent that asked, for the team; a campaign's
// client does not see it, and an unreadable access refuses.
func TestFindingRetests_NameWhoAskedToTheTeam(t *testing.T) {
	auto, manual := shared.NewID(), shared.NewID()
	labels := recordLabels{views: map[vialabel.Record]map[shared.ID]vialabel.View{
		vialabel.RecordFindingRetest: {auto: {ID: shared.NewID(), Name: "Desk Assistant"}},
		vialabel.RecordPentestRetest: {manual: {ID: shared.NewID(), Name: "Report helper"}},
	}}
	run := func(a readAccess) (code int, got []FindingRetestResponse, ok bool) {
		h := &FindingRetestHandler{logger: logger.NewNop()}
		h.SetViaLabels(labels, a)
		page := []FindingRetestResponse{{ID: auto.String()}, {ID: manual.String()}}
		w := httptest.NewRecorder()
		ok = h.attachVias(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil), shared.NewID().String(), shared.NewID().String(), page[:1], page[1:])
		return w.Code, page, ok
	}
	if _, got, ok := run(readAccess{}); !ok || got[0].Via == nil || got[0].Via.Name != "Desk Assistant" || got[1].Via == nil || got[1].Via.Name != "Report helper" {
		t.Errorf("team: %+v, %v", got, ok)
	}
	if _, got, ok := run(readAccess{access: finding.FindingReadAccess{ClientOnly: true}}); !ok || got[0].Via != nil || got[1].Via != nil {
		t.Errorf("client: %+v, %v", got, ok)
	}
	if code, _, ok := run(readAccess{err: errors.New("db down")}); ok || code < http.StatusBadRequest {
		t.Errorf("unreadable access: %d, %v", code, ok)
	}
}

// failingLabels cannot be read.
type failingLabels struct{ vialabel.Reader }

func (failingLabels) LabelsOf(context.Context, shared.ID, vialabel.Record, []shared.ID) (map[shared.ID]vialabel.View, error) {
	return nil, errors.New("db down")
}

// memberRequest is a request of a signed-in member.
func memberRequest() *http.Request {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, shared.NewID().String())
	return httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
}

// A pending severity change names the agent that asked, for the team only.
func TestSeverityRequest_NamesWhoAskedToTheTeam(t *testing.T) {
	id := shared.NewID()
	labels := recordLabels{views: map[vialabel.Record]map[shared.ID]vialabel.View{
		vialabel.RecordSeverityRequest: {id: {ID: shared.NewID(), Name: "Desk Assistant"}},
	}}
	run := func(l vialabel.Reader, a readAccess) (*SeverityRequestResponse, error) {
		q := &SeverityRequestResponse{ID: id.String()}
		return q, labelSeverityRequest(memberRequest(), l, a, shared.NewID().String(), shared.NewID().String(), q)
	}
	if q, err := run(labels, readAccess{}); err != nil || q.Via == nil || q.Via.Name != "Desk Assistant" {
		t.Errorf("team: %+v, %v", q.Via, err)
	}
	if q, err := run(labels, readAccess{access: finding.FindingReadAccess{ClientOnly: true}}); err != nil || q.Via != nil {
		t.Errorf("client: %+v, %v", q.Via, err)
	}
	if _, err := run(labels, readAccess{err: errors.New("db down")}); err == nil {
		t.Error("unreadable access passes")
	}
	if _, err := run(failingLabels{}, readAccess{}); err == nil {
		t.Error("unreadable labels pass")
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
