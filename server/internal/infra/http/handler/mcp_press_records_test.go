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

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func (b *manyBench) ask(t *testing.T) {
	t.Helper()
	b.asks, b.conf.perms = true, bulkPerms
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

// A press is the person's own act: no limit of the application stops it, and
// it uses none of it up.
func TestPress_OfSeveralRecordsIsNotCounted(t *testing.T) {
	b := newManyBench(t, 3)
	b.ask(t)
	b.policy.ActsLimits = map[string]int{"work": 1, "day": 1}
	if _, err := b.press(b.ids[:2]...); err != nil || len(b.moved) != 2 {
		t.Errorf("%v, moved %v", err, b.moved)
	}
	ctx := b.ctx(bulkPerms)
	for l, v := range b.h.changeLimits(ctx, middleware.GetMCPPrincipal(ctx)) {
		if v.Left != nil && *v.Left != v.Limit {
			t.Errorf("%s: %d of %d left", l, *v.Left, v.Limit)
		}
	}
}

// People hear once about the findings of one press.
func TestPress_NoticesGathered(t *testing.T) {
	b := newManyBench(t, 3)
	b.ask(t)
	var gathered, sent int
	b.h.gatherNotices = func(ctx context.Context) (context.Context, func()) {
		gathered++
		return ctx, func() { sent++ }
	}
	if _, err := b.press(); err != nil || gathered != 1 || sent != 1 || len(b.moved) != 3 {
		t.Errorf("gathered %d, sent %d, moved %d, %v", gathered, sent, len(b.moved), err)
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

func (p *pressRecorder) OwnSettingAsks(*http.Request, *mcpoauthapp.ConfirmationView) bool {
	return false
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
