package handler

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// seenHandler knows n findings of the kind and gives their ids in order.
func seenHandler(t *testing.T, n int, source vulnerability.FindingSource) (*MCPHandler, *fakeFindingReader, *detailsFake, []shared.ID) {
	t.Helper()
	h, fr, d := detailsHandler(t, source)
	fr.set = map[shared.ID]*vulnerability.Finding{}
	ids := make([]shared.ID, 0, n)
	for range n {
		f, err := vulnerability.NewFinding(shared.MustIDFromString(detailsTenant), shared.NewID(), source, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		fr.set[f.ID()] = f
		ids = append(ids, f.ID())
	}
	return h, fr, d, ids
}

func connectionCtx(t *testing.T, a mcpoauthapp.DetailsAccess, perms []string) context.Context {
	t.Helper()
	const user = "018f5a1e-0000-7000-8000-0000000000aa"
	ctx := context.WithValue(t.Context(), middleware.TenantIDKey, detailsTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, user)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, false)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	return context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: "g1", TenantID: detailsTenant, UserID: user, Details: a})
}

var allDetails = []string{"description", "location", "evidence"}

func TestFindingsAsSeen_ASetIsReadAtOnce(t *testing.T) {
	h, fr, d, ids := seenHandler(t, 10, vulnerability.FindingSourceDAST)
	missing := shared.NewID()
	ctx, note := withDetailsNote(connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes))
	got, _, err := h.findingsAsSeen(ctx, detailsTenant, append(ids, missing, ids[0]), findingAsk{Parts: allDetails})
	if err != nil || len(got) != 10 || fr.setReads != 1 || len(d.parts) != 1 {
		t.Fatalf("%d findings, %d and %d reads: %v", len(got), fr.setReads, len(d.parts), err)
	}
	if _, ok := got[missing]; ok {
		t.Error("a finding nobody knows is there")
	}
	for _, id := range ids {
		if s := got[id]; s.Details != seenFull || len(s.LeftOut) != 0 || s.Finding["details"] == nil || s.Finding["finding_id"] == nil && s.Finding["id"] == nil {
			t.Fatalf("%s: %+v", id, s)
		}
	}
	// The audit names every finding whose details went, each once.
	if len(note.findings) != 10 {
		t.Errorf("the audit names %d findings", len(note.findings))
	}
}

func TestFindingsAsSeen_SaysWhatIsHeldBack(t *testing.T) {
	for _, tc := range []struct {
		name   string
		access mcpoauthapp.DetailsAccess
		source vulnerability.FindingSource
		reason string
	}{
		{"switch off", mcpoauthapp.DetailsOff, vulnerability.FindingSourceDAST, "off"},
		{"not consented", mcpoauthapp.DetailsNotConsented, vulnerability.FindingSourceDAST, "not_consented"},
		{"closed kind", mcpoauthapp.DetailsAllowed, vulnerability.FindingSourceRedTeam, "not_shared"},
	} {
		h, _, d, ids := seenHandler(t, 2, tc.source)
		got, _, err := h.findingsAsSeen(connectionCtx(t, tc.access, allReadScopes), detailsTenant, ids, findingAsk{Parts: append([]string{"history", "comments"}, allDetails...)})
		if err != nil || len(got) != 2 || len(d.parts) != 0 {
			t.Fatalf("%s: %d findings, %d reads: %v", tc.name, len(got), len(d.parts), err)
		}
		s := got[ids[0]]
		if s.Details != seenLimited || s.Finding["details"] != nil || strings.Join(s.leftOutNames(), ",") != "description,location,evidence,comments,history" {
			t.Errorf("%s: %+v", tc.name, s)
		}
		if string(s.LeftOut[0].Reason) != tc.reason || string(s.LeftOut[4].Reason) != tc.reason {
			t.Errorf("%s: reasons %+v", tc.name, s.LeftOut)
		}
	}
}

// Work is also given to people who may not read findings: they get none here.
func TestFindingsAsSeen_NeedsTheRight(t *testing.T) {
	h, fr, _, ids := seenHandler(t, 1, vulnerability.FindingSourceDAST)
	got, _, err := h.findingsAsSeen(connectionCtx(t, mcpoauthapp.DetailsAllowed, []string{"assets:read"}), detailsTenant, ids, findingAsk{Parts: allDetails})
	if !errors.Is(err, shared.ErrForbidden) || len(got) != 0 || fr.setReads != 0 {
		t.Fatalf("%v %v, %d reads", got, err, fr.setReads)
	}
}

func TestFindingsAsSeen_TheLimitLeavesTheRestOut(t *testing.T) {
	h, _, d, ids := seenHandler(t, 5, vulnerability.FindingSourceDAST)
	h.SetFindingDetails(d, 3)
	// Two connections of one person share the hour.
	got := map[shared.ID]findingSeen{}
	for i, set := range [][]shared.ID{ids[:2], ids[2:]} {
		ctx := connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes)
		middleware.GetMCPPrincipal(ctx).GrantID = []string{"g1", "g2"}[i]
		part, _, err := h.findingsAsSeen(ctx, detailsTenant, set, findingAsk{Parts: allDetails})
		if err != nil || len(part) != len(set) {
			t.Fatalf("%d findings: %v", len(part), err)
		}
		maps.Copy(got, part)
	}
	for i, id := range ids {
		s := got[id]
		if i < 3 && s.Details != seenFull || i >= 3 && (s.Details != seenLimited || s.LeftOut[0].Reason != detailsReasonTooMany || s.Finding["details"] != nil) {
			t.Errorf("finding %d: %+v", i, s)
		}
	}
}

func TestFindingsAsSeen_AFailedReadIsNotSilence(t *testing.T) {
	h, _, d, ids := seenHandler(t, 2, vulnerability.FindingSourceDAST)
	d.err = errors.New("away")
	got, _, err := h.findingsAsSeen(connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes), detailsTenant, ids, findingAsk{Parts: allDetails})
	if s := got[ids[1]]; err != nil || s.Details != seenLimited || s.LeftOut[0].Reason != detailsReasonUnavailable {
		t.Fatalf("%+v %v", got[ids[1]], err)
	}
}

func TestFindingsAsSeen_RefusesWhatItDoesNotKnow(t *testing.T) {
	h, _, _, ids := seenHandler(t, 1, vulnerability.FindingSourceDAST)
	ctx := connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes)
	if _, _, err := h.findingsAsSeen(ctx, detailsTenant, ids, findingAsk{Parts: []string{"attachments"}}); err == nil {
		t.Error("an unknown part was not refused")
	}
	if _, _, err := h.findingsAsSeen(ctx, detailsTenant, make([]shared.ID, maxSeenFindings+1), findingAsk{}); err == nil {
		t.Error("too many findings were not refused")
	}
}

// The size holds after JSON escaping, what was shortened is named, and a
// second pass of the result guard changes nothing.
func TestFindingsAsSeen_Size(t *testing.T) {
	h, _, d, ids := seenHandler(t, 1, vulnerability.FindingSourceDAST)
	d.out = findingdetails.Details{
		Description: strings.Repeat("Đăng nhập không cần mật khẩu. ", 130),
		Advice:      "Ask for a password.",
		Location:    &findingdetails.Location{Address: "https://shop.example.com/admin"},
		Evidence:    &findingdetails.Texts{Request: "GET /admin HTTP/1.1", Response: strings.Repeat("<a>&</a>", 600)},
	}
	for _, limit := range []int{0, 6000, 3000, 1500, 1} {
		h.SetFindingDetails(d, 0)
		got, _, err := h.findingsAsSeen(connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes), detailsTenant, ids, findingAsk{Parts: allDetails, MaxBytes: limit})
		if err != nil {
			t.Fatal(err)
		}
		s := got[ids[0]]
		b, _ := json.Marshal(s.Finding)
		again, _ := json.Marshal(guardUntrusted(s.Finding))
		if string(b) != string(again) {
			t.Errorf("limit %d: a second pass changes the finding", limit)
		}
		left, _ := json.Marshal(s.LeftOut)
		switch limit {
		case 0:
			if s.Details != seenFull || len(s.LeftOut) != 0 {
				t.Errorf("no limit: %s %s", s.Details, left)
			}
		case 1:
			if s.Details != seenLimited || s.Finding["details"] != nil || !strings.Contains(string(left), `{"part":"location","reason":"cut"}`) {
				t.Errorf("limit 1: %s", b)
			}
		default:
			if len(b) > limit || len(b) < limit*8/10 || s.Details != seenLimited {
				t.Errorf("limit %d: %d bytes, %s", limit, len(b), s.Details)
			}
			if string(left) != `[{"part":"description","reason":"cut"},{"part":"response","reason":"cut"}]` || !strings.Contains(string(b), "Ask for a password.") {
				t.Errorf("limit %d: left out %s", limit, left)
			}
		}
	}
}

// The largest texts still give an answer: the size of one finding is below
// that of a result.
func TestGetFinding_TheLargestDetailsAreCutNotRefused(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceManual)
	big := strings.Repeat("<", 8000)
	d.out = findingdetails.Details{Description: big, Advice: big, ClosingNote: big, Evidence: &findingdetails.Texts{Request: big, Response: big, Output: big, Code: big}}
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
	if text := out["text"].(string); failed || detailsOf(out) == nil || !strings.Contains(text, `{"part":"code","reason":"cut"}`) {
		t.Fatalf("%.300s", text)
	}
}

func TestGetFinding_SaysWhoCanAllowDetails(t *testing.T) {
	h, _, _ := detailsHandler(t, vulnerability.FindingSourceDAST)
	for access, want := range map[mcpoauthapp.DetailsAccess]string{
		mcpoauthapp.DetailsOff:          "owner or administrator",
		mcpoauthapp.DetailsNotConsented: "connect it again",
		mcpoauthapp.DetailsUnverified:   "register",
		"key":                           "sign in",
	} {
		out, _ := callAs(t, h, access, "get_finding", withAll)
		if help, _ := out["details_help"].(string); !strings.Contains(help, want) {
			t.Errorf("%s: %q", access, help)
		}
	}
	if out, _ := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll); out["details_help"] != nil {
		t.Errorf("allowed: %v", out["details_help"])
	}
}

func TestHourWindow(t *testing.T) {
	h, _, d, _ := seenHandler(t, 0, vulnerability.FindingSourceDAST)
	h.SetFindingDetails(d, 0)
	w, start := h.detailsReads, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i := range 3600 {
		if wait, last := w.add("org/person", start.Add(time.Duration(i)*time.Second/2)); wait != 0 || last != (i == 3599) {
			t.Fatalf("finding %d waits %d seconds, last %v", i+1, wait, last)
		}
	}
	for i := range 3 {
		if wait, last := w.add("org/person", start.Add(50*time.Minute)); wait != 600 || last {
			t.Errorf("finding %d waits %d seconds, last %v", 3601+i, wait, last)
		}
	}
	for _, key := range []string{"org/other", "other/person"} {
		if wait, _ := w.add(key, start.Add(50*time.Minute)); wait != 0 {
			t.Errorf("%s waits for somebody else", key)
		}
	}
	for i := range 3601 {
		if _, last := w.add("org/person", start.Add(time.Hour)); last != (i == 3599) {
			t.Fatalf("the next hour, finding %d: last %v", i+1, last)
		}
	}
	if len(w.open) != 3 {
		t.Errorf("%d hours are kept", len(w.open))
	}
}

// Reaching the limit is one entry of its own in an hour, also when nothing is
// refused and however many calls follow.
func TestGetFinding_TheLimitIsAuditedOnceAnHour(t *testing.T) {
	h, _, d := detailsHandler(t, vulnerability.FindingSourceDAST)
	h.SetFindingDetails(d, 2)
	rec := &fakeAuditRepo{}
	h.SetAuditService(auditapp.NewAuditService(rec, logger.NewNop()))
	reached := func() (out []*auditdom.AuditLog) {
		for _, l := range rec.logs {
			if l.Action() == auditdom.ActionMCPDetailsLimitReached {
				out = append(out, l)
			}
		}
		return out
	}
	for i := range 2 {
		callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll)
		if n := len(reached()); n != i {
			t.Fatalf("%d entries after finding %d of 2", n, i+1)
		}
	}
	for range 3 {
		if out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withAll); !failed {
			t.Fatalf("over the limit: %v", out)
		}
	}
	got := reached()
	if len(got) != 1 || got[0].ResourceID() != "g1" || got[0].Metadata()["findings_per_hour"] != 2 || got[0].Result() != auditdom.ResultSuccess {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
}

// What does not fit in one answer comes later: whole findings, in their order,
// not counted and not in the audit before they go.
func TestFindingsAsSeen_WhatDoesNotFitComesLater(t *testing.T) {
	h, _, d, ids := seenHandler(t, maxSeenFindings, vulnerability.FindingSourceDAST)
	h.SetFindingDetails(d, maxSeenFindings) // each one once, no more
	d.out = findingdetails.Details{Description: strings.Repeat("The page opens without a password. ", 110),
		Evidence: &findingdetails.Texts{Request: "GET /admin HTTP/1.1", Response: strings.Repeat("order list ", 500)}}
	ctx, note := withDetailsNote(connectionCtx(t, mcpoauthapp.DetailsAllowed, allReadScopes))
	var got []shared.ID
	calls := 0
	for rest := ids; len(rest) > 0; calls++ {
		seen, later, err := h.findingsAsSeen(ctx, detailsTenant, rest, findingAsk{Parts: allDetails})
		if err != nil || len(seen) == 0 || len(seen)+len(later) != len(rest) || !slices.Equal(later, rest[len(seen):]) {
			t.Fatalf("%d now and %d later of %d: %v", len(seen), len(later), len(rest), err)
		}
		all := map[string]any{}
		for id, s := range seen {
			if s.Details != seenFull {
				t.Fatalf("a finding was cut: %+v", s.LeftOut)
			}
			all[id.String()] = s.Finding
		}
		if b, _ := json.Marshal(all); len(b) > mcpMaxResultBytes*4/5 {
			t.Errorf("%d bytes in one answer", len(b))
		}
		got = append(got, rest[:len(seen)]...)
		if len(note.findings) != len(got) {
			t.Errorf("the audit names %d findings, %d went", len(note.findings), len(got))
		}
		rest = later
	}
	if calls < 2 || !slices.Equal(got, ids) {
		t.Errorf("%d calls gave %d findings", calls, len(got))
	}
}
