package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// An AI must have read a finding's evidence on its own connection before it
// may file it as a false positive (docs/specs/agent-skills.md).

type fakeReadMarks struct {
	values         map[string]string
	ttl            time.Duration
	getErr, setErr error
}

func (f *fakeReadMarks) Get(_ context.Context, key string) (string, bool, error) {
	v, ok := f.values[key]
	return v, ok, f.getErr
}

func (f *fakeReadMarks) Set(_ context.Context, key, value string, ttl time.Duration) error {
	if f.setErr == nil {
		f.values[key], f.ttl = value, ttl
	}
	return f.setErr
}

type evidenceCase struct {
	h     *MCPHandler
	f     *vulnerability.Finding
	req   *fakeApprovalRequester
	d     *detailsFake
	marks *fakeReadMarks
	// who calls
	tenant, user, grant string
	access              mcpoauthapp.DetailsAccess
}

func newEvidenceCase(t *testing.T) *evidenceCase {
	t.Helper()
	f := makeScannerFinding(t)
	h, reader, req := newProposeHandler(t, f)
	reader.set = map[shared.ID]*vulnerability.Finding{f.ID(): f}
	d := &detailsFake{out: someDetails()}
	h.SetFindingDetails(d, 0)
	marks := &fakeReadMarks{values: map[string]string{}}
	h.SetReadMarks(marks)
	return &evidenceCase{h: h, f: f, req: req, d: d, marks: marks, tenant: wtTenant, user: wtUser, grant: wtGrant, access: mcpoauthapp.DetailsAllowed}
}

// call runs one tool as the connection and gives the text of the answer.
func (c *evidenceCase) call(t *testing.T, tool, args string) (string, bool) {
	t.Helper()
	perms := []string{"findings:read", "findings:write"}
	ctx := context.WithValue(t.Context(), middleware.TenantIDKey, c.tenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, c.user)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, false)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: c.grant, TenantID: c.tenant, UserID: c.user,
		Permissions: perms, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, RunsAtOnce: true, Details: c.access})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", bytes.NewBufferString(body)))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
	return resultText(out)
}

func (c *evidenceCase) read(t *testing.T, include string) {
	t.Helper()
	if text, isErr := c.call(t, "get_finding", `{"finding_id":"`+c.f.ID().String()+`","include":[`+include+`]}`); isErr {
		t.Fatalf("get_finding: %s", text)
	}
}

func (c *evidenceCase) proposeArgs(status string) string {
	extra := ""
	if status == "accepted" {
		extra = `"expires_at":"` + time.Now().Add(240*time.Hour).UTC().Format(time.RFC3339) + `",`
	}
	return `{"finding_id":"` + c.f.ID().String() + `","status":"` + status + `","closure_reason":"` +
		map[string]string{"false_positive": "detection_error", "accepted": "risk_accepted"}[status] + `",` + extra +
		`"justification":"The banner is from a load balancer; the backend runs TLS 1.3 only."}`
}

func (c *evidenceCase) propose(t *testing.T) (string, bool) {
	t.Helper()
	return c.call(t, "propose_finding_status", c.proposeArgs("false_positive"))
}

// refused asserts an evidence_first answer that names the next call and that
// filed nothing.
func (c *evidenceCase) refused(t *testing.T) string {
	t.Helper()
	before := len(c.req.got)
	text, isErr := c.propose(t)
	var a struct {
		State string   `json:"state"`
		Error mcpError `json:"error"`
	}
	if !isErr || json.Unmarshal([]byte(text), &a) != nil || a.Error.Code != "evidence_first" || a.State != "nothing_changed" {
		t.Fatalf("want evidence_first: %v %s", isErr, text)
	}
	call := `get_finding with {"finding_id":"` + c.f.ID().String() + `","include":["evidence"]}`
	if !strings.Contains(a.Error.Message, call) || !a.Error.Retryable {
		t.Fatalf("the refusal does not name the next call: %s", a.Error.Message)
	}
	if len(c.req.got) != before {
		t.Fatal("a request was filed")
	}
	return a.Error.Message
}

// filed asserts that the request was filed and what it records about the read.
func (c *evidenceCase) filed(t *testing.T, want vulnerability.AIRead) {
	t.Helper()
	before := len(c.req.got)
	if text, isErr := c.propose(t); isErr {
		t.Fatalf("propose: %s", text)
	}
	if len(c.req.got) != before+1 || c.req.got[before].AIRead != want {
		t.Fatalf("filed %d, ai_read %q, want %q", len(c.req.got)-before, c.req.got[len(c.req.got)-1].AIRead, want)
	}
}

func TestProposeFalsePositive_NeedsTheEvidenceRead(t *testing.T) {
	c := newEvidenceCase(t)
	// Refused calls are not counted against the changes of the hour.
	c.h.SetActLimits(newMemoryActCounter(1, time.Hour), newMemoryActCounter(1, time.Hour))
	c.refused(t)
	c.read(t, `"description","location","history"`)
	c.refused(t)
	c.refused(t)
	c.read(t, `"evidence"`)
	c.filed(t, vulnerability.AIReadEvidence)
	if c.marks.ttl != 24*time.Hour {
		t.Errorf("a read counts for %s", c.marks.ttl)
	}
	for _, v := range c.marks.values {
		if strings.Contains(v, "GET /admin") || strings.Contains(v, "Admin</h1>") {
			t.Errorf("the mark holds content: %s", v)
		}
	}
}

func TestProposeFalsePositive_StatusChangedSinceTheRead(t *testing.T) {
	c := newEvidenceCase(t)
	c.read(t, `"evidence"`)
	if err := c.f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	if msg := c.refused(t); !strings.Contains(msg, "changed") {
		t.Errorf("message: %s", msg)
	}
	c.read(t, `"evidence"`)
	c.filed(t, vulnerability.AIReadEvidence)
}

func TestProposeFalsePositive_ReadOfAnotherConnectionDoesNotCount(t *testing.T) {
	for name, change := range map[string]func(*evidenceCase){
		"another connection of the person": func(c *evidenceCase) { c.grant = shared.NewID().String() },
		"another person":                   func(c *evidenceCase) { c.user = shared.NewID().String() },
		"another organization":             func(c *evidenceCase) { c.tenant = shared.NewID().String() },
	} {
		t.Run(name, func(t *testing.T) {
			c := newEvidenceCase(t)
			c.read(t, `"evidence"`)
			change(c)
			c.refused(t)
		})
	}
}

func TestProposeFalsePositive_WhatTheApproverIsTold(t *testing.T) {
	none := findingdetails.Details{LeftOut: []findingdetails.LeftOut{{Part: "evidence", Reason: findingdetails.ReasonNone}}}
	secret := findingdetails.Details{Secret: &findingdetails.Secret{},
		LeftOut: []findingdetails.LeftOut{{Part: "match", Reason: findingdetails.ReasonUnsafe}}}
	withheld := findingdetails.Details{LeftOut: []findingdetails.LeftOut{{Part: "response", Reason: findingdetails.ReasonLogin}}}
	orders := someDetails()
	orders.Suspicious = []string{"response"}
	for name, tc := range map[string]struct {
		out  findingdetails.Details
		want vulnerability.AIRead
	}{
		"evidence":                   {someDetails(), vulnerability.AIReadEvidence},
		"evidence that gives orders": {orders, vulnerability.AIReadSuspicious},
		"nothing stored":             {none, vulnerability.AIReadNoneStored},
		"a secret, value hidden":     {secret, vulnerability.AIReadEvidence},
		"all of it held back":        {withheld, vulnerability.AIReadNotAvailable},
	} {
		t.Run(name, func(t *testing.T) {
			c := newEvidenceCase(t)
			c.d.out = tc.out
			c.refused(t)
			c.read(t, `"evidence"`)
			c.filed(t, tc.want)
		})
	}
}

func TestProposeFalsePositive_NoDetailsForThisConnectionIsNotABlock(t *testing.T) {
	c := newEvidenceCase(t)
	c.access = mcpoauthapp.DetailsOff
	c.filed(t, vulnerability.AIReadNotAvailable)
}

func TestProposeFalsePositive_StoreDownIsNotABlock(t *testing.T) {
	c := newEvidenceCase(t)
	c.marks.getErr = errors.New("down")
	c.filed(t, vulnerability.AIReadUnknown)
}

func TestProposeFalsePositive_ReadThatFailedDoesNotCount(t *testing.T) {
	c := newEvidenceCase(t)
	c.d.err = errors.New("down")
	c.read(t, `"evidence"`)
	c.refused(t)
}

func TestProposeFalsePositive_TooManyReadsIsABlock(t *testing.T) {
	c := newEvidenceCase(t)
	c.h.SetFindingDetails(c.d, 1)
	c.h.detailsReads.add(c.tenant+"/"+c.user, time.Now())
	msg := c.refused(t)
	if !strings.Contains(msg, "seconds") {
		t.Errorf("no time to try again: %s", msg)
	}
}

func TestProposeFalsePositive_ThroughChangeWith(t *testing.T) {
	c := newEvidenceCase(t)
	args := `{"tool":"propose_finding_status","arguments":` + c.proposeArgs("false_positive") + `}`
	text, isErr := c.call(t, "change_with", args)
	if !isErr || !strings.Contains(text, "evidence_first") || len(c.req.got) != 0 {
		t.Fatalf("change_with: %v %s", isErr, text)
	}
}

func TestProposeAccepted_NeedsNoRead(t *testing.T) {
	c := newEvidenceCase(t)
	if text, isErr := c.call(t, "propose_finding_status", c.proposeArgs("accepted")); isErr || len(c.req.got) != 1 || c.req.got[0].AIRead != "" {
		t.Fatalf("accepted: %v %s", isErr, text)
	}
}

// Without a shared store the marks live in this process, for a day.
func TestMemoryReadMarksExpire(t *testing.T) {
	m, ctx := newMemoryReadMarks(), context.Background()
	now := time.Now()
	m.now = func() time.Time { return now }
	if err := m.Set(ctx, "k", "v", time.Hour); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := m.Get(ctx, "k"); !ok || v != "v" {
		t.Fatal("not kept")
	}
	now = now.Add(time.Hour)
	if _, ok, _ := m.Get(ctx, "k"); ok {
		t.Error("a read counts after its time")
	}
}
