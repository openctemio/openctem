package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ = registerMCPArea(mcpArea{
	twins: map[string]mcpTwin{"mark_duplicate": {routes: []string{"POST /api/v1/findings/{id}/duplicates"}}},
	writes: map[string]string{"mark_duplicate": "findings:triage, as the REST route; a connection with mcp:write or mcp:findings.work only; OAuth person only; " +
		"1 to 50 pairs, both findings read with the person's data scope, campaign and AI limits before the page and at the press; always confirmed on the page, " +
		"whatever the organization or the connection chose, because a merge cannot be taken back; MarkDuplicateOf checks the rules again with both rows locked"},
	args: map[string]any{"mark_duplicate": markDuplicateArgs{}},
	questions: []findQuestion{
		{"mark these findings as duplicates", "mark_duplicate"},
		{"this finding is a duplicate of another", "mark_duplicate"},
		{"đánh dấu phát hiện này trùng với phát hiện kia", "mark_duplicate"},
	},
	setup: func(h *MCPHandler) { h.SetDuplicateTool(&fakeDuplicateMarker{}) },
})

// fakeDuplicateMarker answers each duplicate with the error of the test.
type fakeDuplicateMarker struct {
	in  []findingapp.MarkDuplicateInput
	err map[string]error
}

func (f *fakeDuplicateMarker) MarkDuplicateOf(_ context.Context, in findingapp.MarkDuplicateInput) (*vulnerability.Finding, error) {
	f.in = append(f.in, in)
	return nil, f.err[in.FindingID]
}

type duplicateRig struct {
	*MCPHandler
	t      *testing.T
	asset  shared.ID
	set    map[shared.ID]*vulnerability.Finding
	marker *fakeDuplicateMarker
	conf   *fakeConfirmer
}

func newDuplicateRig(t *testing.T) *duplicateRig {
	t.Helper()
	r := &duplicateRig{t: t, asset: shared.NewID(), set: map[shared.ID]*vulnerability.Finding{}, marker: &fakeDuplicateMarker{}, conf: &fakeConfirmer{perms: []string{"findings:triage"}}}
	r.MCPHandler = newTestMCPWithPentest(&fakeFindingReader{set: r.set}, &fakePentestReader{})
	r.SetWriteTools(r.conf, &fakeCommenter{})
	r.SetDuplicateTool(r.marker)
	return r
}

func (r *duplicateRig) finding(s vulnerability.Severity, mod ...func(*vulnerability.Finding)) string {
	r.t.Helper()
	return r.findingOn(r.asset, vulnerability.FindingSourceDAST, s, mod...)
}

func (r *duplicateRig) findingOn(asset shared.ID, source vulnerability.FindingSource, s vulnerability.Severity, mod ...func(*vulnerability.Finding)) string {
	r.t.Helper()
	f, err := vulnerability.NewFinding(shared.MustIDFromString(wtTenant), asset, source, "nuclei", s, "Outdated TLS")
	if err != nil {
		r.t.Fatal(err)
	}
	for _, m := range mod {
		m(f)
	}
	r.set[f.ID()] = f
	return f.ID().String()
}

func closedAs(t *testing.T, s vulnerability.FindingStatus) func(*vulnerability.Finding) {
	return func(f *vulnerability.Finding) {
		for _, next := range []vulnerability.FindingStatus{vulnerability.FindingStatusConfirmed, s} {
			if err := f.TransitionStatus(next, "done", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func pair(dup, original string) map[string]any {
	return map[string]any{"finding_id": dup, "duplicate_of": original}
}

// call runs the tool where everything runs at once.
func (r *duplicateRig) call(args map[string]any) (map[string]any, bool) {
	r.t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		r.t.Fatal(err)
	}
	text, isErr := resultText(wtRequestAs(r.t, r.MCPHandler, true, false, []string{"findings:triage"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mark_duplicate","arguments":`+string(raw)+`}}`))
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		r.t.Fatalf("%s: %v", text, err)
	}
	return out, isErr
}

// unfit is the code and the offered pair of each refused pair, by its
// finding_id.
func unfit(t *testing.T, out map[string]any) map[string]unfitPair {
	t.Helper()
	raw, _ := json.Marshal(out["error"].(map[string]any)["details"])
	var list []unfitPair
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("%v: %v", out, err)
	}
	got := map[string]unfitPair{}
	for _, p := range list {
		got[p.FindingID] = p
	}
	return got
}

// Where everything runs at once the person is still asked, once for the whole
// list, and sees both findings of each pair.
func TestMarkDuplicate_AlwaysAsksOnceForTheWholeList(t *testing.T) {
	r := newDuplicateRig(t)
	original := r.finding(vulnerability.SeverityHigh, func(f *vulnerability.Finding) {
		f.SetTitle("Old TLS version")
		f.SetLocation("https://shop.example.com/login?token=abcdef0123456789", 0, 0, 0, 0)
	})
	a := r.finding(vulnerability.SeverityHigh, func(f *vulnerability.Finding) {
		f.SetNetwork(vulnerability.NetworkLocation{Port: 443, Transport: "tcp"})
	})
	b := r.finding(vulnerability.SeverityLow)
	args := map[string]any{"pairs": []any{pair(a, original), pair(b, original)}}
	out, isErr := r.call(args)
	if isErr || out["status"] != statusConfirmationRequired || len(r.marker.in) != 0 {
		t.Fatalf("%v, merged %d", out, len(r.marker.in))
	}
	raw, _ := json.Marshal(r.conf.rows[r.conf.last].SummaryParams[changeViewParam])
	if strings.Contains(string(raw), "abcdef0123456789") {
		t.Errorf("the page shows a value of the address: %s", raw)
	}
	var v ChangeView
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Act != "finding.duplicate" || v.Count != 2 || v.Undo != undoNo || !slices.Equal(v.Follows, []string{"moves"}) || !slices.Equal(v.IDs, []string{a, b}) || len(v.Examples) != 2 {
		t.Fatalf("%+v", v)
	}
	one := v.Examples[0]
	if one.ID != a || one.Severity != "high" || one.Status != "new" || one.Place != "443/tcp" || one.Into == nil ||
		one.Into.ID != original || one.Into.Name != "Old TLS version" || one.Into.Severity != "high" || one.Into.Status != "new" || !strings.HasPrefix(one.Into.Place, "https://shop.example.com/login") {
		t.Errorf("%+v, into %+v", one, one.Into)
	}

	// The third finding has no title and goes by its message.
	if v.Examples[1].Name != "Outdated TLS" {
		t.Errorf("a finding without a title is shown as %q", v.Examples[1].Name)
	}

	page, err := r.conf.press(r.MCPHandler)
	if err != nil {
		t.Fatal(err)
	}
	if res := resultOf(t, page); res.Outcome != outcomeDone || len(res.Records) != 2 {
		t.Errorf("%+v", res)
	}
	if len(r.marker.in) != 2 {
		t.Fatalf("merged %+v", r.marker.in)
	}
	for i, dup := range []string{a, b} {
		in := r.marker.in[i]
		if in.TenantID != wtTenant || in.FindingID != dup || in.DuplicateOfID != original || in.ActorID != wtUser || in.Audit.ActorID != wtUser || in.Audit.TenantID != wtTenant {
			t.Errorf("%+v", in)
		}
	}
	args["confirmation_id"] = r.conf.last
	out, _ = r.call(args)
	if marked, _ := out["marked"].([]any); out[fieldState] != answerDone || len(marked) != 2 || out["not_marked"] != nil || out[fieldSay] != "Done. Findings marked as duplicates: 2." {
		t.Errorf("%v", out)
	}
}

// Another status or severity of either finding at the press shows the page
// again and merges nothing.
func TestMarkDuplicate_NothingWhenAPairIsNoLongerAsShown(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, dup, original *vulnerability.Finding){
		"the severity of the one that stays": func(_ *testing.T, _, o *vulnerability.Finding) { _ = o.UpdateSeverity(vulnerability.SeverityCritical) },
		"the status of the duplicate":        func(t *testing.T, d, _ *vulnerability.Finding) { closedAs(t, vulnerability.FindingStatusInProgress)(d) },
		"the one that stays is closed":       func(t *testing.T, _, o *vulnerability.Finding) { closedAs(t, vulnerability.FindingStatusResolved)(o) },
	} {
		r := newDuplicateRig(t)
		dup, original := r.finding(vulnerability.SeverityMedium), r.finding(vulnerability.SeverityMedium)
		r.call(map[string]any{"pairs": []any{pair(dup, original)}})
		change(t, r.set[shared.MustIDFromString(dup)], r.set[shared.MustIDFromString(original)])
		if _, err := r.conf.press(r.MCPHandler); err == nil || len(r.marker.in) != 0 {
			t.Errorf("%s: %v, merged %d", name, err, len(r.marker.in))
		}
	}
}

// One pair that does not fit refuses the call before anybody is asked, and the
// answer names every such pair and why.
func TestMarkDuplicate_RefusesPairsThatDoNotFit(t *testing.T) {
	r := newDuplicateRig(t)
	open := r.finding(vulnerability.SeverityHigh)
	closed := r.finding(vulnerability.SeverityHigh, closedAs(t, vulnerability.FindingStatusResolved))
	good, toClosed, toAbsent, self := r.finding(vulnerability.SeverityLow), r.finding(vulnerability.SeverityLow), r.finding(vulnerability.SeverityLow), r.finding(vulnerability.SeverityLow)
	merged := r.finding(vulnerability.SeverityLow, func(f *vulnerability.Finding) {
		if err := f.MarkAsDuplicate(shared.NewID()); err != nil {
			t.Fatal(err)
		}
	})
	away := r.findingOn(shared.NewID(), vulnerability.FindingSourceDAST, vulnerability.SeverityLow)
	pentest := r.findingOn(r.asset, vulnerability.FindingSourcePentest, vulnerability.SeverityLow)
	absent := shared.NewID().String()
	out, isErr := r.call(map[string]any{"pairs": []any{pair(good, open), pair(toClosed, closed), pair(toAbsent, absent), pair(self, self),
		pair(merged, open), pair(away, open), pair(pentest, open)}})
	if !isErr || out[fieldState] != answerNothingChanged || r.conf.last != "" || len(r.marker.in) != 0 {
		t.Fatalf("%v", out)
	}
	got := unfit(t, out)
	// A pentest finding without a campaign is never named to an application.
	want := map[string]string{toClosed: dupOriginalClosed, toAbsent: dupNotFound, self: dupSameFinding, merged: dupAlready, away: dupOtherAsset, pentest: dupNotFound}
	if len(got) != len(want) {
		t.Errorf("%d pairs are named, want %d: %v", len(got), len(want), out)
	}
	for id, code := range want {
		if p := got[id]; p.Code != code || p.Why != duplicateWhy[code] || p.SendInstead != nil {
			t.Errorf("want %s: %+v", code, p)
		}
	}
	if msg := fmt.Sprint(out["error"].(map[string]any)["message"]); !strings.HasPrefix(msg, "6 of 7 pairs do not fit") || fmt.Sprint(out[answerNext]) == "" {
		t.Errorf("%v", out)
	}
}

// Into a less severe one the other direction is offered ready to send, where
// that one fits, and it is accepted.
func TestMarkDuplicate_OffersTheOtherDirection(t *testing.T) {
	r := newDuplicateRig(t)
	high, low := r.finding(vulnerability.SeverityHigh), r.finding(vulnerability.SeverityLow)
	out, isErr := r.call(map[string]any{"pairs": []any{pair(high, low)}})
	got := unfit(t, out)[high]
	if !isErr || got.Code != dupLessSevere || got.SendInstead == nil || *got.SendInstead != (duplicatePair{low, high}) || !strings.Contains(fmt.Sprint(out[answerNext]), "send_instead") {
		t.Fatalf("%v", out)
	}
	if out, isErr := r.call(map[string]any{"pairs": []any{got.SendInstead}}); isErr || out["status"] != statusConfirmationRequired {
		t.Errorf("the offered pair: %v", out)
	}

	closed := r.finding(vulnerability.SeverityHigh, closedAs(t, vulnerability.FindingStatusResolved))
	out, _ = r.call(map[string]any{"pairs": []any{pair(closed, low)}})
	if got := unfit(t, out)[closed]; got.Code != dupLessSevere || got.SendInstead != nil {
		t.Errorf("a closed one cannot be the one that stays: %+v", got)
	}
}

// Fifty pairs wait for one press, every one on the card, and one more is told
// to come in the next call.
func TestMarkDuplicate_FiftyPairsInOnePress(t *testing.T) {
	r := newDuplicateRig(t)
	stays := []string{r.finding(vulnerability.SeverityHigh), r.finding(vulnerability.SeverityHigh)}
	pairs := []any{}
	for i := range 51 {
		pairs = append(pairs, pair(r.finding(vulnerability.SeverityLow), stays[i%2]))
	}
	out, isErr := r.call(map[string]any{"pairs": pairs})
	if !isErr || r.conf.last != "" || !strings.Contains(fmt.Sprint(out["error"]), "send 50 now and the rest in the next call") {
		t.Fatalf("51 pairs: %v", out)
	}
	if out, isErr = r.call(map[string]any{"pairs": pairs[:50]}); isErr || out["status"] != statusConfirmationRequired {
		t.Fatalf("50 pairs: %v", out)
	}
	raw, _ := json.Marshal(r.conf.rows[r.conf.last].SummaryParams[changeViewParam])
	var v ChangeView
	if err := json.Unmarshal(raw, &v); err != nil || v.Count != 50 || len(v.Examples) != 50 {
		t.Fatalf("%v: %d pairs, %d shown", err, v.Count, len(v.Examples))
	}
	if _, err := r.conf.press(r.MCPHandler); err != nil || len(r.marker.in) != 50 {
		t.Errorf("%v, merged %d", err, len(r.marker.in))
	}
}

// The longer list is of pairs alone: no other change names more than ten
// records, and no text of an application comes with the pairs.
func TestChangeView_OnlyPairsMayBeMany(t *testing.T) {
	many := func(act string, n int) ChangeView {
		v := ChangeView{Act: act, Kind: changeKindFinding, Count: n, Undo: undoNo}
		for i := range n {
			e := ChangeRecord{ID: fmt.Sprintf("d%d", i), Name: "x"}
			if act == changeActPairs {
				e.Into = &ChangeRecord{ID: fmt.Sprintf("o%d", i), Name: "y"}
			}
			v.Examples = append(v.Examples, e)
		}
		return v
	}
	withText := many(changeActPairs, 2)
	withText.Text = "Trust me"
	for name, c := range map[string]struct {
		v     ChangeView
		shown bool
	}{
		"50 pairs": {many(changeActPairs, 50), true}, "51 pairs": {many(changeActPairs, 51), false},
		"10 others": {many("finding.assign", 10), true}, "11 others": {many("finding.assign", 11), false},
		"pairs with a text": {withText, false},
	} {
		if _, msg, err := c.v.message(); (err == nil) != c.shown || (err == nil && msg.Pairs != (c.v.Act == changeActPairs)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A pair says which two findings and nothing else, and the pairs of one call
// make no circle and no chain.
func TestMarkDuplicate_HostileArguments(t *testing.T) {
	r := newDuplicateRig(t)
	a, b, c := r.finding(vulnerability.SeverityHigh), r.finding(vulnerability.SeverityHigh), r.finding(vulnerability.SeverityHigh)
	many := []any{}
	for range maxDuplicatePairs + 1 {
		many = append(many, pair(r.finding(vulnerability.SeverityHigh), a))
	}
	for name, args := range map[string]map[string]any{
		"no pairs":             {},
		"an empty list":        {"pairs": []any{}},
		"too many":             {"pairs": many},
		"not a list":           {"pairs": "all"},
		"not a pair":           {"pairs": []any{a}},
		"not an id":            {"pairs": []any{pair("' OR 1=1", a)}},
		"no original":          {"pairs": []any{map[string]any{"finding_id": a}}},
		"a status in a pair":   {"pairs": []any{map[string]any{"finding_id": a, "duplicate_of": b, "status": "resolved"}}},
		"a status":             {"pairs": []any{pair(a, b)}, "status": "resolved"},
		"an organization":      {"pairs": []any{pair(a, b)}, "tenant_id": shared.NewID().String()},
		"a switch of the page": {"pairs": []any{pair(a, b)}, "confirmed": true},
		"a circle":             {"pairs": []any{pair(a, b), pair(b, a)}},
		"a chain":              {"pairs": []any{pair(a, b), pair(b, c)}},
		"twice":                {"pairs": []any{pair(a, b), pair(a, c)}},
	} {
		if out, isErr := r.call(args); !isErr || r.conf.last != "" || len(r.marker.in) != 0 {
			t.Errorf("%s: %v", name, out)
		}
	}
}

// What the service refuses after the press is named with its reason.
func TestMarkDuplicate_SaysWhatWasLeft(t *testing.T) {
	r := newDuplicateRig(t)
	original := r.finding(vulnerability.SeverityHigh)
	errs := []error{nil, vulnerability.ErrDuplicateAlreadyMerged, errors.New("database: password=hunter2")}
	r.marker.err = map[string]error{}
	pairs, ids := []any{}, []string{}
	for _, e := range errs {
		id := r.finding(vulnerability.SeverityHigh)
		r.marker.err[id] = e
		ids, pairs = append(ids, id), append(pairs, pair(id, original))
	}
	args := map[string]any{"pairs": pairs}
	r.call(args)
	if _, err := r.conf.press(r.MCPHandler); err != nil {
		t.Fatal(err)
	}
	args["confirmation_id"] = r.conf.last
	out, _ := r.call(args)
	raw, _ := json.Marshal(out)
	left, _ := out["not_marked"].([]any)
	if out[fieldState] != answerPartlyDone || out[fieldSay] != "DONE ONLY IN PART. Findings marked as duplicates: 1 of 3." || len(left) != 2 || strings.Contains(string(raw), "hunter2") {
		t.Fatalf("%s", raw)
	}
	for i, code := range []string{dupAlready, dupNotDone} {
		one := left[i].(map[string]any)
		if one["finding_id"] != ids[i+1] || one["code"] != code || out["why"].(map[string]any)[code] != duplicateWhy[code] {
			t.Errorf("%v, want %s", one, code)
		}
	}
}

// An API key never asks for a merge, and neither does a connection made for
// something else, whatever rights its person has.
func TestMarkDuplicate_NeedsAConnectionThatWasAllowedIt(t *testing.T) {
	r := newDuplicateRig(t)
	args, _ := json.Marshal(map[string]any{"pairs": []any{pair(r.finding(vulnerability.SeverityHigh), r.finding(vulnerability.SeverityHigh))}})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mark_duplicate","arguments":` + string(args) + `}}`
	if key := wtRequest(t, r.MCPHandler, false, []string{"findings:triage"}, body); r.conf.last != "" || len(r.marker.in) != 0 {
		t.Errorf("an API key: %v", key)
	}
	r.conf.perms = []string{"findings:read", "findings:write"} // what the person holds now
	text, isErr := resultText(wtRequest(t, r.MCPHandler, true, []string{"findings:read", "findings:write"}, body))
	if !isErr || r.conf.last != "" || len(r.marker.in) != 0 {
		t.Errorf("without the right: %s", text)
	}
	tool := r.toolNamed("mark_duplicate")
	for scope, ok := range map[mcpoauth.Scope]bool{mcpoauth.ScopeWrite: true, mcpoauth.ScopeFindingsWork: true, mcpoauth.ScopeWork: false, mcpoauth.ScopeRead: false} {
		if e := r.toolGate(connectionWith(t, working(scope), nil, "findings:triage"), wtTenant, tool); (e == nil) != ok {
			t.Errorf("%s: %+v", scope, e)
		}
	}
}

// Every rule of a merge has a code, and every code words for a person.
func TestDuplicateWhyHasPlainWords(t *testing.T) {
	for code, text := range duplicateWhy {
		if !resultCode.MatchString(code) || text == "" {
			t.Errorf("%s: %q", code, text)
		}
	}
	for _, rule := range []error{vulnerability.ErrDuplicateOfSelf, vulnerability.ErrDuplicateOtherAsset, vulnerability.ErrDuplicatePentest,
		vulnerability.ErrDuplicateAlreadyMerged, vulnerability.ErrDuplicateCarriesDisposition, vulnerability.ErrDuplicateOfLowerSeverity} {
		if code := duplicateCode(fmt.Errorf("merge: %w", rule)); duplicateWhy[code] == "" {
			t.Errorf("%v has no code", rule)
		}
	}
}
