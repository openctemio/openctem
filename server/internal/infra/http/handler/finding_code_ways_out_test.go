package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/aisecond"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/aimask"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A made-up value.
const (
	besideValue = "Winter-Rain-26"
	besideLine  = `client.login("svc_report", "` + besideValue + `")`
)

type noRecorded struct{ aievidence.Store }

func (noRecorded) ForAI(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]evidencedom.ForAI, error) {
	out := map[shared.ID]evidencedom.ForAI{}
	for _, id := range ids {
		out[id] = evidencedom.ForAI{}
	}
	return out, nil
}

func (noRecorded) CountForAI(context.Context, shared.ID, shared.ID) (int, error) { return 0, nil }

type oneFlow struct {
	flows []*vulnerability.FindingDataFlow
	steps map[string][]*vulnerability.FindingFlowLocation
}

func (s oneFlow) GetDataFlowsWithLocations(context.Context, shared.ID, shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error) {
	return s.flows, s.steps, nil
}

func besideFinding(t *testing.T) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "Unsafe call")
	if err != nil {
		t.Fatal(err)
	}
	f.SetLocation("app/sync.py", 7, 7, 0, 0)
	f.SetSnippet(besideLine)
	f.SetContextSnippet("def sync():\n" + besideLine + "\nreturn done")
	f.SetContextStartLine(6)
	f.SetDataFlows([]vulnerability.DataFlow{{Steps: []vulnerability.DataFlowStep{{LocationType: "source",
		Label: besideLine, Message: besideLine, Location: &vulnerability.FindingLocation{Path: "app/sync.py", StartLine: 7, Snippet: besideLine}}}}})
	return f
}

// waysOut renders the finding through every way its code leaves the platform.
func waysOut(t *testing.T, places codeview.Places) map[string]string {
	t.Helper()
	f := besideFinding(t)
	if p, ok := places.(codeviewtest.Places); ok {
		for i := range p.List {
			p.List[i].AssetID = f.AssetID()
		}
	}
	// A failed read gives a Hidden that was not loaded.
	hidden, _ := codeview.Load(context.Background(), places, []*vulnerability.Finding{f})
	out := map[string]string{}

	svc := finding.NewVulnerabilityService(&detailVulnRepo{}, &detailFindingRepo{f: f}, logger.NewNop())
	h := NewVulnerabilityHandler(svc, nil, logger.NewNop())
	h.SetSecretPlaces(places)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/findings/"+f.ID().String(), nil)
	req.SetPathValue("id", f.ID().String())
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, f.TenantID().String())
	ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
	rr := httptest.NewRecorder()
	h.GetFinding(rr, req.WithContext(ctx))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	out["REST"] = rr.Body.String()

	details := findingdetails.NewService(noRecorded{}, nil, nil)
	details.SetSecretPlaces(places)
	all, err := details.Read(context.Background(), []*vulnerability.Finding{f}, []findingdetails.Part{findingdetails.PartEvidence}, shared.NewID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(all[f.ID()])
	if err != nil {
		t.Fatal(err)
	}
	out["outside AI"] = string(raw)
	for _, l := range all[f.ID()].LeftOut {
		out["outside AI"] += fmt.Sprintf("\n%s: %s", l.Part, l.Reason)
	}

	q, err := aiquestion.New(aiquestion.Input{Finding: f, Hidden: hidden, Ceiling: aipolicy.ClassRestricted,
		Enough: func(bool) (bool, []aipolicy.Field) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	out["built-in question"] = q.User

	key := make([]byte, aimask.KeySize)
	b, err := aibundle.NewBuilder(nil).Build(context.Background(), aibundle.Input{TenantID: f.TenantID(), Finding: f, Hidden: hidden,
		Ceiling: aipolicy.ClassRestricted, Policy: aimask.FullPolicy(), RunKey: key})
	if err != nil {
		t.Fatal(err)
	}
	out["bundle"] = b.Text

	m, err := aimask.New(key, aimask.FullPolicy())
	if err != nil {
		t.Fatal(err)
	}
	out["second opinion"] = aisecond.Prompt(aisecond.Request{TenantID: f.TenantID(), Finding: f, Hidden: hidden,
		Ceiling: aipolicy.ClassRestricted, Masker: m, FalsePositive: true})

	id := shared.NewID()
	flows := ticketing.NewDataFlows(oneFlow{
		flows: []*vulnerability.FindingDataFlow{vulnerability.ReconstituteFindingDataFlow(vulnerability.FindingDataFlowData{ID: id, FindingID: f.ID()})},
		steps: map[string][]*vulnerability.FindingFlowLocation{id.String(): {vulnerability.ReconstituteFindingFlowLocation(
			vulnerability.FindingFlowLocationData{DataFlowID: id, LocationType: "source", FilePath: "app/sync.py", StartLine: 7, Snippet: besideLine,
				Label: besideLine, Message: besideLine})}},
	}, "", nil, logger.NewNop())
	flows.SetSecretPlaces(places)
	_, out["ticket"] = flows.Section(context.Background(), f)
	return out
}

func TestCode_EveryWayOutUsesTheStrictWay(t *testing.T) {
	// Without a reported secret the line goes, so the check below is not empty.
	for way, text := range waysOut(t, codeviewtest.Places{}) {
		if !strings.Contains(text, "svc_report") {
			t.Errorf("%s does not carry the code at all: %s", way, text)
		}
	}
	for way, text := range waysOut(t, codeviewtest.Places{List: []codeview.Place{{Path: "app/sync.py", Start: 7, End: 7}}}) {
		if strings.Contains(text, besideValue) {
			t.Errorf("%s carries the value:\n%s", way, text)
		}
	}
}

func TestCode_NeighbourQueryFails_NoCode(t *testing.T) {
	out := waysOut(t, codeviewtest.Places{Err: errors.New("the database is gone")})
	for way, text := range out {
		if strings.Contains(text, besideValue) || strings.Contains(text, "svc_report") {
			t.Errorf("%s carries code that was not checked:\n%s", way, text)
		}
	}
	if !strings.Contains(out["outside AI"], string(findingdetails.ReasonNotChecked)) {
		t.Errorf("left_out does not say why: %s", out["outside AI"])
	}
}

// What a tool ran and what it took out of a file can quote its lines.
func TestCode_EvidenceCommandAndExtractedAreReadAsCode(t *testing.T) {
	f := besideFinding(t)
	it := evidencedom.Item{Kind: evidencedom.KindCommandOutput, Command: besideLine, Extracted: []string{besideLine}}
	secret := codeview.Place{AssetID: f.AssetID(), Path: "app/sync.py", Start: 7, End: 7}
	out, _ := readableEvidence(it, f, codeviewtest.Loaded(t, []codeview.Place{secret}, f))
	if text := out.Command + strings.Join(out.Extracted, ""); text == "" || strings.Contains(text, besideValue) {
		t.Errorf("%q", text)
	}
	if it.Extracted[0] != besideLine {
		t.Error("the stored item was changed")
	}
}
