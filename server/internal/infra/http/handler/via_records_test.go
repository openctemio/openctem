package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Every labeled record that a person can read says who wrote it. A record
// kind without a response here is listed with the reason.
func TestVia_EveryLabeledRecordShowsIt(t *testing.T) {
	shown := map[vialabel.Record]any{
		vialabel.RecordFindingActivity:  FindingActivityResponse{},
		vialabel.RecordFindingComment:   FindingCommentResponse{},
		vialabel.RecordFindingApproval:  ApprovalResponse{},
		vialabel.RecordFindingRetest:    FindingRetestResponse{},
		vialabel.RecordPentestRetest:    FindingRetestResponse{},
		vialabel.RecordRemediationTask:  RemediationTaskResponse{},
		vialabel.RecordRemediationEvent: RemediationTaskEventResponse{},
		vialabel.RecordScanRun:          RunResponse{},
	}
	notYet := map[vialabel.Record]string{
		vialabel.RecordSeverityRequest:     "not shown yet",
		vialabel.RecordScanApprovalRequest: "not shown yet",
		vialabel.RecordNotification:        "a campaign's client gets notifications too: needs a check of the reader",
		vialabel.RecordNotificationOutbox:  "never returned by the API; the message says it in words",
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
func TestFindingRetests_NameTheAgentToTheTeam(t *testing.T) {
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
