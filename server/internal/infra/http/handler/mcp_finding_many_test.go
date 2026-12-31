package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// manyReader knows several findings, each read by its own id.
type manyReader struct {
	moveReader
	findings map[string]*vulnerability.Finding
}

func (m manyReader) GetFindingWithScope(_ context.Context, _, id, _ string, _ bool) (*vulnerability.Finding, error) {
	if f := m.findings[id]; f != nil {
		return f, nil
	}
	return nil, shared.ErrNotFound
}

type manyBench struct {
	h     *MCPHandler
	m     *fakeMover
	conf  *fakeConfirmer
	read  manyReader
	ids   []string
	moved []string
}

// moverOf records which findings were moved, with what.
type moverOf struct {
	*fakeMover
	b *manyBench
}

func (m moverOf) UpdateFindingStatus(ctx context.Context, id, tenantID string, in finding.UpdateFindingStatusInput) (*vulnerability.Finding, error) {
	m.b.moved = append(m.b.moved, id+" "+in.Status+" "+in.Resolution)
	return m.fakeMover.UpdateFindingStatus(ctx, id, tenantID, in)
}

func newManyBench(t *testing.T, n int) *manyBench {
	t.Helper()
	b := &manyBench{conf: &fakeConfirmer{perms: []string{"findings:read", "findings:status", "findings:bulk_update"}, scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}}}
	findings := map[string]*vulnerability.Finding{}
	for range n {
		f := makeScannerFinding(t)
		findings[f.ID().String()] = f
		b.ids = append(b.ids, f.ID().String())
	}
	b.m = &fakeMover{moved: makeScannerFinding(t)}
	b.h = newTestMCP(&fakeFindingReader{})
	b.read = manyReader{moveReader{&fakeFindingReader{finding: b.m.moved}, []findinglifecycle.Decision{moveTo(vulnerability.FindingStatusConfirmed)}}, findings}
	b.h.findings = b.read
	b.h.SetWriteTools(b.conf, &fakeCommenter{})
	b.h.SetFindingStatusTool(moverOf{b.m, b}, b.m)
	return b
}

// args gives every finding its own reason.
func (b *manyBench) args(ids ...string) string {
	entries := make([]string, len(ids))
	for i, id := range ids {
		entries[i] = fmt.Sprintf(`{"finding_id":%q,"status":"confirmed","reason":"reason %d"}`, id, slices.Index(b.ids, id))
	}
	return `{"changes":[` + strings.Join(entries, ",") + `]}`
}

func (b *manyBench) call(t *testing.T, perms []string, args string) (map[string]any, string, bool) {
	t.Helper()
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, wtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser, ClientID: "c1",
		HeldAll: true, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, Permissions: perms})
	rec := httptest.NewRecorder()
	was := b.conf.perms
	b.conf.perms = perms
	defer func() { b.conf.perms = was }()
	b.h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_findings","arguments":`+args+`}}`)))
	var resp, out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: %v", rec.Body.String(), err)
	}
	text, isErr := resultText(resp)
	_ = json.Unmarshal([]byte(text), &out)
	return out, text, isErr
}

var bulkPerms = []string{"findings:read", "findings:status", "findings:bulk_update"}

func (b *manyBench) ask(t *testing.T) {
	t.Helper()
	out, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
	if isErr || out["status"] != statusConfirmationRequired || len(b.moved) != 0 {
		t.Fatalf("ask: %s, moved %v", text, b.moved)
	}
}

func (b *manyBench) press(records ...string) (*mcpoauthapp.ConfirmationView, error) {
	return b.h.Press(webSession(), shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtUser), shared.MustIDFromString(b.conf.last),
		b.conf.shown().ViewDigest, records...)
}

// Eight findings, eight reasons: one confirmation, and the page has each.
func TestUpdateFindings_EightReasonsOneConfirmation(t *testing.T) {
	b := newManyBench(t, 8)
	b.ask(t)
	if len(b.conf.rows) != 1 {
		t.Fatalf("%d confirmations", len(b.conf.rows))
	}
	view, err := shownView(b.conf.shown().SummaryParams)
	if err != nil {
		t.Fatal(err)
	}
	items, err := storedItems(b.conf.shown().Items)
	if err != nil || !view.ByRecord || view.Count != 8 || len(items) != 8 {
		t.Fatalf("%+v, %d items, %v", view, len(items), err)
	}
	reasons := map[string]bool{}
	for _, it := range items {
		if it.Name == "" || it.Severity != "medium" || len(it.Fields) != 2 || it.Fields[1].Name != "reason" {
			t.Fatalf("%+v", it)
		}
		reasons[it.Fields[1].New.Value] = true
	}
	if len(reasons) != 8 {
		t.Errorf("reasons %v", reasons)
	}
	if _, err := b.press(); err != nil {
		t.Fatal(err)
	}
	for i, id := range b.ids {
		if !slices.Contains(b.moved, fmt.Sprintf("%s confirmed reason %d", id, i)) {
			t.Errorf("%s: %v", id, b.moved)
		}
	}
}

func TestPress_OnlyChosenRecords(t *testing.T) {
	b := newManyBench(t, 8)
	b.ask(t)
	v, err := b.press(b.ids[:7]...)
	if err != nil {
		t.Fatal(err)
	}
	r := resultOf(t, v)
	if len(b.moved) != 7 || r.Outcome != outcomeDone || r.Counts[outcomeDone] != 7 || r.Counts[outcomeLeftOut] != 1 ||
		!slices.Contains(r.Records, ChangeResult{ID: b.ids[7], Outcome: outcomeLeftOut, Code: leftNotChosen}) {
		t.Errorf("%+v, moved %v", r, b.moved)
	}
	if len(b.conf.chosen) != 7 || slices.Contains(b.conf.chosen, b.ids[7]) {
		t.Errorf("kept in the history: %v", b.conf.chosen)
	}
}

func TestPress_UnknownRecordRefused(t *testing.T) {
	b := newManyBench(t, 3)
	b.ask(t)
	for name, records := range map[string][]string{
		"unknown": {b.ids[0], shared.NewID().String()}, "none": {}, "twice": {b.ids[0], b.ids[0]},
	} {
		if _, err := b.press(records...); !errors.Is(err, errUnknownRecords) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(b.moved) != 0 || !b.conf.shown().Waits() {
		t.Errorf("moved %v, waits %v", b.moved, b.conf.shown().Waits())
	}
}

// A tool whose change is made as one takes no part of it.
func TestPress_PartOfAChangeMadeAsOneRefused(t *testing.T) {
	b := newAssignBench(t, "1", "2")
	b.ask(t)
	_, err := b.h.Press(webSession(), shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtUser), shared.MustIDFromString(b.conf.last),
		b.conf.shown().ViewDigest, "1")
	if !errors.Is(err, errUnknownRecords) || len(b.done) != 0 {
		t.Errorf("%v, %v", err, b.done)
	}
}

// One record changed since it was shown: it stays and is named, the others run.
func TestPress_ChangedRecordStaysOthersRun(t *testing.T) {
	b := newManyBench(t, 3)
	b.ask(t)
	gone := b.ids[1]
	delete(b.read.findings, gone)
	v, err := b.press()
	if err != nil {
		t.Fatal(err)
	}
	r := resultOf(t, v)
	if len(b.moved) != 2 || r.Outcome != outcomePartly || r.Counts[outcomeDone] != 2 ||
		!slices.Contains(r.Records, ChangeResult{ID: gone, Outcome: outcomeLeftOut, Code: mcpErrNotFound}) {
		t.Errorf("%+v, moved %v", r, b.moved)
	}
}

// A consequence that the person did not see stops the whole change.
func TestPress_NewConsequenceStops(t *testing.T) {
	b := newManyBench(t, 2)
	b.ask(t)
	b.m.tickets = true
	_, err := b.press()
	var changed *noLongerAsShownError
	if !errors.As(err, &changed) || changed.View == nil || len(b.moved) != 0 {
		t.Fatalf("%v, moved %v", err, b.moved)
	}
	if _, err := b.press(b.ids[0]); err != nil || len(b.moved) != 1 {
		t.Errorf("after seeing it: %v, moved %v", err, b.moved)
	}
}

func TestPress_RightsLostBeforePress(t *testing.T) {
	b := newManyBench(t, 2)
	b.ask(t)
	b.conf.perms = []string{"findings:read", "findings:status"}
	if _, err := b.press(); !errors.Is(err, errPressEnded) || len(b.moved) != 0 {
		t.Errorf("%v, moved %v", err, b.moved)
	}
}

func TestUpdateFindings_ManyNeedsBulkPermission(t *testing.T) {
	b := newManyBench(t, 2)
	perms := []string{"findings:read", "findings:status"}
	_, text, isErr := b.call(t, perms, b.args(b.ids...))
	if !isErr || !strings.Contains(text, "findings:bulk_update") || !strings.Contains(text, "once for each") || len(b.conf.rows) != 0 {
		t.Errorf("%s", text)
	}
	if out, text, isErr := b.call(t, perms, b.args(b.ids[0])); isErr || out["status"] != statusConfirmationRequired {
		t.Errorf("one finding: %s", text)
	}
}

func TestUpdateFindings_OldShapeSameDigest(t *testing.T) {
	b := newManyBench(t, 1)
	tool := b.h.toolNamed("update_findings")
	digest := func(raw string) string {
		args, _, err := strictArgs(tool, json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return mcpoauthapp.ArgsDigest(tool.Name, args)
	}
	id := b.ids[0]
	old := digest(`{"finding_ids":["` + strings.ToUpper(id) + `"],"status":"confirmed","reason":" why\r\nso "}`)
	now := digest(`{"changes":[{"finding_id":"` + id + `","status":"confirmed","reason":"why\nso"}]}`)
	if old != now {
		t.Errorf("%s and %s", old, now)
	}
}

func TestUpdateFindings_ArgsTooLargeSaysSplit(t *testing.T) {
	b := newManyBench(t, maxChangeRecords)
	reason := strings.Repeat("a", maxStatusReason)
	entries := make([]string, len(b.ids))
	for i, id := range b.ids {
		entries[i] = `{"finding_id":"` + id + `","status":"confirmed","reason":"` + reason + `"}`
	}
	_, text, isErr := b.call(t, bulkPerms, `{"changes":[`+strings.Join(entries, ",")+`]}`)
	if !isErr || !strings.Contains(text, "two calls") || len(b.conf.rows) != 0 {
		t.Errorf("%.300s", text)
	}
}

type pressRecorder struct{ records []string }

func (p *pressRecorder) Press(_ *http.Request, _, _, _ shared.ID, _ string, records ...string) (*mcpoauthapp.ConfirmationView, error) {
	p.records = records
	return nil, errUnknownRecords
}

// The body of a press holds the ids of the largest change.
func TestPress_BodyHolds200Records(t *testing.T) {
	ids := make([]string, maxChangeRecords)
	for i := range ids {
		ids[i] = shared.NewID().String()
	}
	body, _ := json.Marshal(ApproveConfirmationRequest{Digest: strings.Repeat("a", 64), Records: ids})
	p := &pressRecorder{}
	h := NewMCPConnectionsHandler(nil, logger.NewNop())
	h.SetPresser(p)
	req := webSession()
	route := chi.NewRouteContext()
	route.URLParams.Add("id", shared.NewID().String())
	req = httptest.NewRequestWithContext(context.WithValue(req.Context(), chi.RouteCtxKey, route), http.MethodPost, "/", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	h.ApproveConfirmation(rec, req)
	if len(p.records) != maxChangeRecords || rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "records chosen") {
		t.Errorf("%d records, %d %s", len(p.records), rec.Code, rec.Body.String())
	}
}
