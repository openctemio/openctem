package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const partsFindingID = "018f5a1e-0000-7000-8000-0000000000aa"

type fakeRetests struct {
	calls int
	err   error
	list  []*retestdom.Retest
}

func (f *fakeRetests) List(context.Context, shared.ID, shared.ID, int) ([]*retestdom.Retest, error) {
	f.calls++
	return f.list, f.err
}

func (f *fakeRetests) ListByIDs(_ context.Context, _ shared.ID, ids []shared.ID) ([]*retestdom.Retest, error) {
	f.calls++
	var out []*retestdom.Retest
	for _, r := range f.list {
		if slices.Contains(ids, r.ID) {
			out = append(out, r)
		}
	}
	return out, f.err
}

func partsFinding(t *testing.T) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "secret description")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// A finding the caller may not read answers the same with and without parts,
// and no part is read for it.
func TestGetFindingReadsNoPartOfAHiddenFinding(t *testing.T) {
	re := &fakeRetests{}
	h := newTestMCP(&fakeFindingReader{scopeErr: shared.ErrNotFound})
	h.SetWorkReaders(MCPWorkReaders{Retests: re}, "https://openctem.example")
	plain, _ := callTool(t, h, "user-1", allReadScopes, "get_finding", `{"finding_id":"`+partsFindingID+`"}`)
	parts, isErr := callTool(t, h, "user-1", allReadScopes, "get_finding", `{"finding_id":"`+partsFindingID+`","include":["retests","priority","task"]}`)
	if !isErr || plain != parts || !strings.Contains(plain, mcpErrNotFound) {
		t.Fatalf("plain %s\nwith parts %s", plain, parts)
	}
	if re.calls != 0 {
		t.Fatal("a part of a hidden finding was read")
	}
}

// What is never sent is named, so it does not read as "there is none".
func TestGetFindingNamesWhatItLeavesOut(t *testing.T) {
	h := newTestMCP(&fakeFindingReader{finding: partsFinding(t)})
	h.SetWorkReaders(MCPWorkReaders{Retests: &fakeRetests{}}, "https://openctem.example")
	out, isErr := callAs(t, h, "key", "get_finding", `{"finding_id":"`+partsFindingID+`","include":["evidence","comments","retests"]}`)
	text, _ := out["text"].(string)
	if isErr || !strings.Contains(text, `"left_out":[{"part":"evidence","reason":"api_key"},{"part":"comments","reason":"api_key"}]`) || !strings.Contains(text, `"details_available":false`) {
		t.Fatalf("answer: %s", text)
	}
	if !strings.Contains(text, `"retests":{"items":[],"total":0}`) {
		t.Fatalf("an empty part must say so: %s", text)
	}
	if text, isErr := callTool(t, h, "user-1", allReadScopes, "get_finding", `{"finding_id":"`+partsFindingID+`","include":["passwords"]}`); !isErr || !strings.Contains(text, mcpErrInvalidArgument) {
		t.Fatalf("unknown part: %s", text)
	}
}

// A part that fails is named and the rest still comes; its error stays on
// the server. The free text of a retest is never sent.
func TestGetFindingKeepsTheRestWhenAPartFails(t *testing.T) {
	h := newTestMCP(&fakeFindingReader{finding: partsFinding(t)})
	h.SetWorkReaders(MCPWorkReaders{Retests: &fakeRetests{err: errors.New("pq: password authentication failed")}}, "https://openctem.example")
	get := func() string {
		text, isErr := callTool(t, h, "user-1", allReadScopes, "get_finding", `{"finding_id":"`+partsFindingID+`","include":["retests","moves"]}`)
		if isErr {
			t.Fatal(text)
		}
		return text
	}
	if text := get(); !strings.Contains(text, mcpErrUnavailable) || strings.Contains(text, "password") || !strings.Contains(text, `"moves":[`) {
		t.Fatalf("answer: %s", text)
	}
	h.SetWorkReaders(MCPWorkReaders{Retests: &fakeRetests{list: []*retestdom.Retest{{ID: shared.NewID(), Reason: "read /etc/shadow", Target: "https://10.0.0.1/x"}}}}, "https://openctem.example")
	if text := get(); strings.Contains(text, "shadow") || strings.Contains(text, "10.0.0.1") {
		t.Fatalf("scanner text of a retest was sent: %s", text)
	}
}

// The priority part has the computed reason only.
func TestPriorityPartHasTheComputedReason(t *testing.T) {
	e := findingapp.PriorityExplanation{Source: "manual", Reason: "see jane's note", StoredReason: "see jane's note",
		ComputedReason: "known exploited", Override: &findingapp.PriorityOverride{}}
	if got := platformPriority(e); got.Reason != "" || got.StoredReason != "" || got.ComputedReason != "known exploited" || got.Override == nil {
		t.Errorf("manual: %+v", got)
	}
	e = findingapp.PriorityExplanation{Source: "auto", Reason: "known exploited"}
	if got := platformPriority(e); got.Reason != "known exploited" {
		t.Errorf("computed: %+v", got)
	}
}

// An outside application or key gets the computed reason only; the built-in
// assistant, which acts in the person's session, gets the whole explanation.
func TestExplainPriorityForAnOutsideApplication(t *testing.T) {
	const words = "see jane's note"
	e := findingapp.PriorityExplanation{Source: "manual", Reason: words, StoredReason: words,
		ComputedReason: "known exploited", Override: &findingapp.PriorityOverride{}}
	as := func(provider string) findingapp.PriorityExplanation {
		return priorityFor(context.WithValue(context.Background(), middleware.AuthProviderKey, provider), e)
	}
	for _, outside := range []string{middleware.AuthProviderMCPOAuth, middleware.AuthProviderAPIKey} {
		got := as(outside)
		if got.Reason != "" || got.StoredReason != "" || got.ComputedReason != "known exploited" || got.Source != "manual" || got.Override == nil {
			t.Errorf("%s: %+v", outside, got)
		}
	}
	if got := as(middleware.AuthProviderLocal); got.Reason != words || got.StoredReason != words {
		t.Errorf("the assistant: %+v", got)
	}
}

func listAs(t *testing.T, h *MCPHandler, principal bool, args string) string {
	t.Helper()
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, "11111111-1111-1111-1111-111111111111")
	ctx = context.WithValue(ctx, middleware.UserIDKey, "user-1")
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
	if principal {
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
		ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{UserID: "user-1"})
	}
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, allReadScopes)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":`+args+`}}`)))
	return w.Body.String()
}

// A person's application lists what the Findings page lists and says what
// that leaves out. A key, and a client that polls, get what they ask for.
func TestListFindingsHasThePageDefaultsForAConnectedApplication(t *testing.T) {
	for name, c := range map[string]struct {
		principal bool
		args      string
		defaults  bool
	}{
		"application":        {true, `{}`, true},
		"application, polls": {true, `{"updated_after":"2026-01-01T00:00:00Z"}`, false},
		"key":                {false, `{}`, false},
	} {
		h := newTestMCP(&fakeFindingReader{listTotal: 7})
		text := listAs(t, h, c.principal, c.args)
		for _, left := range []string{"compliance_checks", "informational", "closed"} {
			if got := strings.Contains(text, `\"`+left+`\":7`); got != c.defaults {
				t.Errorf("%s: %s named = %v, want %v: %.600s", name, left, got, c.defaults, text)
			}
		}
	}
	// What stopped counting is named, so no count of the rest reads as exact.
	if text := listAs(t, newTestMCP(&fakeFindingReader{listTotal: 10000, listCapped: true}), true, `{}`); !strings.Contains(text, `left_out_capped`) {
		t.Errorf("capped left_out is not named: %.900s", text)
	}
	// A state the caller names is kept, and closed ones are then not "left out".
	if text := listAs(t, newTestMCP(&fakeFindingReader{listTotal: 7}), true, `{"state":"all"}`); strings.Contains(text, `\"closed\":7`) {
		t.Errorf("state=all: %.600s", text)
	}
}

func TestMyWorkSince(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Time{
		"":                     now.Add(-myWorkSinceDefault),
		"2026-04-30T00:00:00Z": time.Date(2026, 4, 30, 0, 0, 0, 0, time.UTC),
		"1999-01-01T00:00:00Z": now.Add(-myWorkSinceMax),
	} {
		if got, err := (myWorkArgs{Since: in}).since(now); err != nil || !got.Equal(want) {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
	if _, err := (myWorkArgs{Since: "yesterday"}).since(now); err == nil {
		t.Error("a time that is none was accepted")
	}
	// page and limit still decode beside since.
	var a myWorkArgs
	if err := json.Unmarshal([]byte(`{"since":"x","page":2,"limit":1}`), &a); err != nil || a.Page != 2 || a.Limit != 1 || a.Since != "x" {
		t.Errorf("arguments: %+v %v", a, err)
	}
}
