package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A 409 FINDING_CHANGED names the stored status, severity and assignee, so
// the client can tell a change of the field it writes (a real conflict) from
// a change elsewhere on the finding (its own comment, a watcher), which it
// writes over at once instead of telling the person someone else changed it.
func TestFindingConflictNamesTheFieldsItGuards(t *testing.T) {
	assignee := shared.NewID()
	cur := vulnerability.ReconstituteFinding(vulnerability.FindingData{
		ID: shared.NewID(), TenantID: shared.NewID(), AssetID: shared.NewID(),
		Severity: vulnerability.SeverityHigh, Status: vulnerability.FindingStatusInProgress,
		AssignedTo: &assignee,
	})
	cur.RestoreRowVersion(9)
	rec := httptest.NewRecorder()
	if !writeFindingConflict(rec, &vulnerability.FindingConflictError{FindingID: cur.ID(), Current: cur}) {
		t.Fatal("a conflict is answered")
	}
	var body struct {
		Code    string                `json:"code"`
		Details findingChangedDetails `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	d := body.Details
	if rec.Code != http.StatusConflict || body.Code != string(CodeFindingChanged) || d.RowVersion == nil || *d.RowVersion != 9 ||
		d.Status != "in_progress" || d.Severity != "high" || d.AssigneeID != assignee.String() {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}
