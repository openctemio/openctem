package handler

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	savedviewapp "github.com/openctemio/openctem/server/internal/app/savedview"
	"github.com/openctemio/openctem/server/pkg/domain/savedview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

var _ = registerMCPArea(mcpArea{
	twins: map[string]mcpTwin{"list_saved_views": {routes: []string{"GET /api/v1/views"}, onePage: onePage{"findings:read", "the saved views of the Findings page only"}}},
	questions: []findQuestion{
		{"show my saved views", "list_saved_views"},
		{"which saved filter do I have", "list_saved_views"},
		{"các bộ lọc đã lưu của tôi", "list_saved_views"},
	},
	setup: func(h *MCPHandler) { h.SetSavedViews(&fakeViews{}) },
})

// fakeViews holds views of the Findings page; spec is what each one filters.
type fakeViews struct {
	list   []*savedview.View
	spec   *filterspec.Spec
	caller savedviewapp.Caller
}

func (f *fakeViews) List(_ context.Context, c savedviewapp.Caller, _ string) ([]*savedview.View, error) {
	f.caller = c
	return f.list, nil
}

func (f *fakeViews) Spec(_ context.Context, c savedviewapp.Caller, id shared.ID, _ string) (*filterspec.Spec, *savedview.View, error) {
	f.caller = c
	for _, v := range f.list {
		if v.ID == id {
			return f.spec, v, nil
		}
	}
	return nil, nil, savedview.ErrNotFound
}

func TestListFindings_ASavedViewIsNamedClearly(t *testing.T) {
	a, b, c := shared.NewID(), shared.NewID(), shared.NewID()
	views := &fakeViews{spec: &filterspec.Spec{}, list: []*savedview.View{{ID: a, Name: "Internet facing"}, {ID: b, Name: "Mine"}, {ID: c, Name: "mine"}}}
	fr := &fakeFindingReader{}
	h := newTestMCP(fr)
	h.SetSavedViews(views)
	person := shared.NewID().String()
	for view, want := range map[string]string{
		a.String():              "",
		"internet facing":       "",
		"Mine":                  "several saved views",
		"mine too":              "no saved view",
		shared.NewID().String(): "no saved view",
	} {
		fr.gotListSpec = nil
		text, isErr := callTool(t, h, person, []string{"findings:read"}, "list_findings", `{"view":"`+view+`"}`)
		if isErr != (want != "") || !strings.Contains(text, want) {
			t.Errorf("%q: error %v, want %q: %.300s", view, isErr, want, text)
		}
		if (fr.gotListSpec != nil) != (want == "") {
			t.Errorf("%q: the list ran %v", view, fr.gotListSpec != nil)
		}
	}
	if views.caller.UserID.String() != person || views.caller.TenantID.String() != testTenantUUID {
		t.Errorf("the views were read for %+v", views.caller)
	}
	// A key without a person has no saved views.
	if text, isErr := callTool(t, h, "", []string{"findings:read"}, "list_saved_views", `{}`); !isErr {
		t.Errorf("without a person: %s", text)
	}
}

func TestGatherChanges(t *testing.T) {
	x, y, z := shared.NewID(), shared.NewID(), shared.NewID()
	at := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	var list vulnerability.FindingChanges
	for i, f := range []shared.ID{x, y, x, x, z, x} {
		c := vulnerability.FindingChange{FindingID: f, Type: vulnerability.ActivityStatusChanged}
		c.At, c.ID = at.Add(time.Duration(i)*time.Minute), shared.NewID()
		list.Changes = append(list.Changes, c)
	}
	list.End = vulnerability.ChangePlace{At: at.Add(time.Hour), ID: shared.NewID()}

	all := gatherChanges(list, 3)
	if len(all.ids) != 3 || all.more || all.end != list.End || !all.rows[x].ChangedAt.Equal(at.Add(5*time.Minute)) || len(all.rows[x].What) != 1 {
		t.Errorf("all: %+v", all)
	}
	// The third finding does not fit: the next call begins with its change.
	two := gatherChanges(list, 2)
	if len(two.ids) != 2 || !two.more || two.end != list.Changes[3].ChangePlace || !two.rows[x].ChangedAt.Equal(at.Add(3*time.Minute)) {
		t.Errorf("two: %+v", two)
	}
}

func TestMyWork_ChangesAfter(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	since := now.Add(-time.Hour)
	if p, err := (myWorkArgs{}).changesAfter(since, now); err != nil || !p.At.Equal(since) || !p.ID.IsZero() {
		t.Errorf("no cursor: %+v %v", p, err)
	}
	want := vulnerability.ChangePlace{At: now.Add(-time.Minute + 1234*time.Microsecond), ID: shared.NewID()}
	if p, err := (myWorkArgs{ChangesAfter: changesCursor(want)}).changesAfter(since, now); err != nil || !p.At.Equal(want.At) || p.ID != want.ID {
		t.Errorf("cursor: %+v %v, want %+v", p, err, want)
	}
	old := changesCursor(vulnerability.ChangePlace{At: now.AddDate(-1, 0, 0), ID: want.ID})
	if p, err := (myWorkArgs{ChangesAfter: old}).changesAfter(since, now); err != nil || !p.At.Equal(now.Add(-myWorkSinceMax)) {
		t.Errorf("old cursor: %+v %v", p, err)
	}
	for _, bad := range []string{"x", "2026-05-01T00:00:00Z", "2026-05-01T00:00:00Z_x", "x_" + want.ID.String()} {
		if _, err := (myWorkArgs{ChangesAfter: bad}).changesAfter(since, now); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// fakeChanges is the history of one organization, in order.
type fakeChanges struct{ all []vulnerability.FindingChange }

func (f fakeChanges) ChangesSince(_ context.Context, q vulnerability.ChangesQuery) (vulnerability.FindingChanges, error) {
	out := vulnerability.FindingChanges{End: q.After}
	for _, c := range f.all {
		if !c.At.After(q.After.At) {
			continue
		}
		out.Changes, out.End = append(out.Changes, c), c.ChangePlace
	}
	return out, nil
}

// What does not fit in one answer comes with the next, also when findings the
// person may not see stand between: with a hidden one after the cut the cursor
// must not pass one that was never shown.
func TestMyWork_NoChangeIsPassedOver(t *testing.T) {
	h, fr, _, ids := seenHandler(t, maxSeenFindings, vulnerability.FindingSourceDAST)
	long := strings.Repeat("&", 240)
	at := time.Now().Add(-time.Hour)
	var history fakeChanges
	var want []string
	visible := map[shared.ID]*vulnerability.Finding{}
	for i, id := range ids {
		c := vulnerability.FindingChange{FindingID: id, Type: vulnerability.ActivityStatusChanged}
		c.At, c.ID = at.Add(time.Duration(i)*time.Second), shared.NewID()
		history.all = append(history.all, c)
		if i == 20 || i > 40 && i%2 == 0 {
			continue // the person may not open it
		}
		f, err := vulnerability.NewFinding(shared.MustIDFromString(detailsTenant), shared.NewID(), vulnerability.FindingSourceDAST, long[:100], vulnerability.SeverityHigh, long)
		if err != nil {
			t.Fatal(err)
		}
		f.SetTitle(long)
		f.SetLocation("https://shop.example.com/"+long[:200], 0, 0, 0, 0)
		visible[id] = f
		want = append(want, id.String())
	}
	fr.set = visible
	h.work.Changes = history
	ctx := connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes)
	var got []string
	after, pages := vulnerability.ChangePlace{At: at.Add(-time.Second)}, 0
	for more := true; more; pages++ {
		out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
		if err := h.workChanges(ctx, detailsTenant, shared.NewID().String(), after, time.Now(), out); err != nil || pages > 10 {
			t.Fatalf("page %d: %v", pages, err)
		}
		rows, _ := out.data["changes"].([]*changedFindingDTO)
		for _, r := range rows {
			got = append(got, r.FindingID)
		}
		more, _ = out.meta["changes_more"].(bool)
		cursor, _ := out.meta["changes_cursor"].(string)
		var err error
		if after, err = (myWorkArgs{ChangesAfter: cursor}).changesAfter(at, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if pages < 2 {
		t.Fatal("everything fitted in one answer: the findings of this test are too small")
	}
	if !slices.Equal(got, want) {
		t.Errorf("%d pages told %d changed findings, want %d", pages, len(got), len(want))
	}
}
