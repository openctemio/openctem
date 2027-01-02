package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const detailsTenant = "018f5a1e-0000-7000-8000-000000000001"

// detailsFake answers fixed details and records what it was asked.
type detailsFake struct {
	parts [][]findingdetails.Part
	out   findingdetails.Details
	err   error
}

func (d *detailsFake) Read(_ context.Context, findings []*vulnerability.Finding, parts []findingdetails.Part, _ shared.ID, _ findingdetails.Sources) (map[shared.ID]findingdetails.Details, error) {
	d.parts = append(d.parts, parts)
	out := map[shared.ID]findingdetails.Details{}
	for _, f := range findings {
		out[f.ID()] = d.out
	}
	return out, d.err
}

func someDetails() findingdetails.Details {
	return findingdetails.Details{
		Description: strings.Repeat("The page answers without a password. ", 60),
		Location:    &findingdetails.Location{Address: "https://shop.example.com/admin"},
		Evidence:    &findingdetails.Texts{Request: "GET /admin HTTP/1.1", Response: strings.Repeat("<h1>Admin</h1>\n", 300)},
	}
}

func (d *detailsFake) CommentText(context.Context, *vulnerability.Finding, shared.ID, shared.ID) (string, shared.ID, bool, error) {
	return "", shared.ID{}, false, nil
}

func detailsHandler(t *testing.T, source vulnerability.FindingSource) (*MCPHandler, *fakeFindingReader, *detailsFake) {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.MustIDFromString(detailsTenant), shared.NewID(), source, "tool", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	fr, d := &fakeFindingReader{finding: f}, &detailsFake{out: someDetails()}
	h := newTestMCP(fr)
	h.SetFindingDetails(d, 0)
	return h, fr, d
}

// callAs calls a tool as a connection whose details access is a; "key" is an
// oct_ key.
func callAs(t *testing.T, h *MCPHandler, a mcpoauthapp.DetailsAccess, tool, args string) (map[string]any, bool) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", bytes.NewBufferString(body))
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, detailsTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, "018f5a1e-0000-7000-8000-0000000000aa")
	ctx = context.WithValue(ctx, middleware.PermissionsKey, allReadScopes)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, false)
	if a == "key" {
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
	} else {
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
		ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: "g1", TenantID: detailsTenant, UserID: "018f5a1e-0000-7000-8000-0000000000aa", Details: a})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(ctx))
	var resp rpcResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error != nil {
		t.Fatalf("%v %+v", err, resp.Error)
	}
	var r struct {
		IsError bool                    `json:"isError"`
		Content []struct{ Text string } `json:"content"`
	}
	if err := json.Unmarshal(resp.Result, &r); err != nil || len(r.Content) == 0 {
		t.Fatalf("result %s: %v", resp.Result, err)
	}
	out := map[string]any{}
	if err := json.Unmarshal([]byte(r.Content[0].Text), &out); err != nil && !r.IsError {
		t.Fatalf("%q: %v", r.Content[0].Text, err)
	}
	out["text"] = r.Content[0].Text
	return out, r.IsError
}

const (
	findingArg = `"finding_id":"018f5a1e-0000-7000-8000-0000000000f1"`
	withAll    = `{` + findingArg + `,"include":["description","location","evidence"]}`
)

func detailsOf(out map[string]any) map[string]any {
	u, _ := out["untrusted_data"].(map[string]any)
	d, _ := u["details"].(map[string]any)
	return d
}

func TestGetFinding_DetailsWhenAllowed(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	got := detailsOf(out)
	if failed || got == nil || out["details_available"] != true {
		t.Fatalf("%v", out)
	}
	// The guard's short cap (1,024 characters) does not cut them.
	want := someDetails()
	ev, _ := got["evidence"].(map[string]any)
	if got["description"] != strings.TrimSpace(want.Description) && got["description"] != want.Description || ev["response"] != want.Evidence.Response {
		t.Errorf("a text was cut: %v", got)
	}
	if len(d.parts) != 1 || !slices.Equal(d.parts[0], findingdetails.Parts[:3]) {
		t.Errorf("asked for %v", d.parts)
	}
	// Not asked for: only the word that they can be had.
	out, _ = callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", `{`+findingArg+`}`)
	if out["details_available"] != true || detailsOf(out) != nil || len(d.parts) != 1 {
		t.Errorf("without include: %v, %d reads", out, len(d.parts))
	}
}

func TestGetFinding_DetailsRefusedWithTheReason(t *testing.T) {
	for a, reason := range map[mcpoauthapp.DetailsAccess]string{
		mcpoauthapp.DetailsOff: "off", "": "off", mcpoauthapp.DetailsNotConsented: "not_consented",
		mcpoauthapp.DetailsUnverified: "unverified_application", "key": "api_key",
	} {
		h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
		out, failed := callAs(t, h, a, "get_finding", withAll)
		if failed || out["details_available"] != false || detailsOf(out) != nil || len(d.parts) != 0 {
			t.Errorf("%q: %v, %d reads", a, out, len(d.parts))
		}
		left, _ := out["left_out"].([]any)
		if len(left) != 3 {
			t.Errorf("%q: left out %v", a, left)
			continue
		}
		for _, l := range left {
			if m, _ := l.(map[string]any); m["reason"] != reason {
				t.Errorf("%q: %v, want %s", a, l, reason)
			}
		}
	}
}

// Scope and campaign come first: nothing of a finding the person may not read
// is built.
func TestGetFinding_DetailsNeverWidenTheScope(t *testing.T) {
	h, fr, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	fr.scopeErr = shared.ErrNotFound
	if out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll); !failed || len(d.parts) != 0 {
		t.Fatalf("%v, %d reads", out, len(d.parts))
	}
	if fr.gotTenant != detailsTenant {
		t.Errorf("read for %q", fr.gotTenant)
	}
}

func TestGetFinding_DetailsOfAPentestFindingAreElsewhere(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourcePentest)
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	if len(d.parts) != 0 || detailsOf(out) != nil {
		t.Fatalf("%v", out)
	}
	if !failed && !strings.Contains(out["text"].(string), "get_pentest_finding") {
		t.Errorf("the other tool is not named: %v", out)
	}
}

func TestGetFinding_DetailsUnknownPartIsRefused(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	for _, bad := range []string{`["x"]`, `["evidence","x"]`, `7`} {
		if _, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", `{`+findingArg+`,"include":`+bad+`}`); !failed || len(d.parts) != 0 {
			t.Errorf("include %s was accepted", bad)
		}
	}
}

func TestGetFinding_DetailsAreCounted(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	h.SetFindingDetails(d, 3)
	for i := range 3 {
		if _, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll); failed {
			t.Fatalf("call %d refused", i+1)
		}
	}
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	if !failed || !strings.Contains(out["text"].(string), "rate_limited") || len(d.parts) != 3 {
		t.Fatalf("call 4: %v, %d reads", out, len(d.parts))
	}
	if _, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", `{`+findingArg+`}`); failed {
		t.Error("the call without details is refused too")
	}
}

func TestGetFinding_DetailsMarkOrders(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	d.out.Suspicious = []string{"response"}
	d.out.LeftOut = []findingdetails.LeftOut{{Part: "request", Reason: findingdetails.ReasonLogin}}
	out, _ := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	sus, _ := out["suspicious"].([]any)
	if len(sus) != 1 || sus[0] != "response" {
		t.Errorf("suspicious: %v", out["suspicious"])
	}
	if left, _ := json.Marshal(out["left_out"]); string(left) != `[{"part":"request","reason":"login"}]` {
		t.Errorf("left out: %s", left)
	}
}

// The details could not be built: the rest of the answer still comes and
// nothing says that nothing is recorded.
func TestGetFinding_DetailsFailureIsNotSilence(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	d.err = errors.New("pq: connection refused at 192.0.2.7")
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	text := out["text"].(string)
	if failed || out["finding_id"] == nil || !strings.Contains(text, `"unavailable"`) || strings.Contains(text, "192.0.2.7") {
		t.Fatalf("%v", out)
	}
}

func TestListFindings_CarriesNoDetails(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	if _, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "list_findings", `{"include":["evidence"]}`); !failed {
		t.Error("list_findings accepts include")
	}
	if out, _ := callAs(t, h, mcpoauthapp.DetailsAllowed, "list_findings", `{}`); detailsOf(out) != nil || len(d.parts) != 0 {
		t.Errorf("%v", out)
	}
}

// A kind nobody decided to share is closed and does not count, and says so
// before anything is asked for.
func TestGetFinding_ClosedKindsAreNotAvailable(t *testing.T) {
	for _, source := range []vulnerability.FindingSource{
		vulnerability.FindingSourceIncident, vulnerability.FindingSourceThreatIntel,
		vulnerability.FindingSourceRedTeam, vulnerability.FindingSourceBugBounty,
	} {
		h, _, d := detailsHandler(t, source)
		out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
		if failed || out["details_available"] != false || out["details_tool"] != nil || len(d.parts) != 0 {
			t.Errorf("%s: %v", source, out)
		}
	}
}

// The assistant of the console reads as the person's session; its answers go
// to a model connection with its own switch.
func TestSessionTools_RefuseDetails(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, detailsTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, "018f5a1e-0000-7000-8000-0000000000aa")
	ctx = context.WithValue(ctx, middleware.PermissionsKey, allReadScopes)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderLocal)
	r := h.SessionTools(req.WithContext(ctx)).Call(ctx, "get_finding", json.RawMessage(withAll))
	if r.ErrorCode != "invalid_argument" || len(d.parts) != 0 {
		t.Fatalf("%+v, %d reads", r, len(d.parts))
	}
}

// typedReason is a priority a person set, with the reason they typed.
type typedReason struct{}

func (typedReason) ExplainFinding(_ context.Context, _, fid shared.ID) (*findingapp.PriorityExplanation, error) {
	return &findingapp.PriorityExplanation{FindingID: fid.String(), Source: "manual", Reason: "the board asked", StoredReason: "the board asked",
		ComputedReason: "in KEV", Override: &findingapp.PriorityOverride{}}, nil
}

// Parts and details come from one include, and neither changes the other:
// without the switch the parts still come, with it both do.
func TestGetFinding_PartsAndDetailsTogether(t *testing.T) {
	args := `{` + findingArg + `,"include":["evidence","priority","comments","description","evidence"]}`
	for a, sent := range map[mcpoauthapp.DetailsAccess]bool{mcpoauthapp.DetailsAllowed: true, mcpoauthapp.DetailsOff: false} {
		h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
		h.priority = typedReason{}
		out, failed := callAs(t, h, a, "get_finding", args)
		u, _ := out["untrusted_data"].(map[string]any)
		parts, _ := u["parts"].(map[string]any)
		if failed || parts["priority"] == nil || (detailsOf(out) != nil) != sent || out["details_available"] != sent {
			t.Errorf("%q: %v", a, out)
		}
		if strings.Contains(out["text"].(string), "the board asked") {
			t.Errorf("%q: the priority part carries what a person typed", a)
		}
		if sent && (len(d.parts) != 1 || !slices.Equal(d.parts[0], []findingdetails.Part{findingdetails.PartDescription, findingdetails.PartEvidence, findingdetails.PartComments})) {
			t.Errorf("read %v", d.parts)
		}
		want := `null`
		if !sent {
			want = `[{"part":"description","reason":"off"},{"part":"evidence","reason":"off"},{"part":"comments","reason":"off"}]`
		}
		if left, _ := json.Marshal(out["left_out"]); string(left) != want {
			t.Errorf("%q left out: %s", a, left)
		}
	}
}

// The words a person typed for a priority stay in the console, also for a
// connection that reads details.
func TestExplainPriority_NeverSendsTheTypedReason(t *testing.T) {
	h, _, _ := detailsHandler(t, vulnerability.FindingSourceDAST)
	h.priority = typedReason{}
	for _, a := range []mcpoauthapp.DetailsAccess{mcpoauthapp.DetailsAllowed, mcpoauthapp.DetailsOff, "key"} {
		out, failed := callAs(t, h, a, "explain_finding_priority", `{`+findingArg+`}`)
		text := out["text"].(string)
		if failed || strings.Contains(text, "the board asked") || !strings.Contains(text, "in KEV") || !strings.Contains(text, "manual") {
			t.Errorf("%q: %s", a, text)
		}
	}
}

// The audit entry says which parts went and which did not, never a text.
func TestGetFinding_DetailsAreAudited(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	rec := &fakeAuditRepo{}
	h.SetAuditService(auditapp.NewAuditService(rec, logger.NewNop()))
	d.out.LeftOut = []findingdetails.LeftOut{{Part: "output", Reason: findingdetails.ReasonLogin}}
	d.out.Suspicious = []string{"response"}
	callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	callAs(t, h, mcpoauthapp.DetailsOff, "get_finding", withAll)
	callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", `{`+findingArg+`}`)
	if len(rec.logs) != 3 {
		t.Fatalf("%d audit entries", len(rec.logs))
	}
	for i, want := range []map[string]any{
		{"details_sent": "description,location,request,response", "details_left_out": "output:login", "details_suspicious": "response"},
		{"details_sent": nil, "details_left_out": "description:off,location:off,evidence:off", "details_suspicious": nil},
		{"details_sent": nil, "details_left_out": nil, "details_suspicious": nil},
	} {
		for k, v := range want {
			if got := rec.logs[i].Metadata()[k]; got != v {
				t.Errorf("entry %d, %s: %v, want %v", i, k, got, v)
			}
		}
		if all, _ := json.Marshal(rec.logs[i].Metadata()); strings.Contains(string(all), "Admin") || strings.Contains(string(all), "without a password") {
			t.Errorf("entry %d holds a text: %s", i, all)
		}
	}
}
