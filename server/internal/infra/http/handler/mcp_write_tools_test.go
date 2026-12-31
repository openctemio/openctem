package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type fakeConfirmer struct {
	approved map[string]string // id -> digest
	requests int
	shown    map[string]any
}

func (f *fakeConfirmer) RequestConfirmationWith(_ context.Context, _ *mcpoauthapp.Principal, _, digest, summary string, msg *mcpoauthapp.SummaryMessage, _ mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error) {
	f.requests++
	f.shown = msg.Params
	if !strings.Contains(summary, "triage note") {
		return nil, mcpoauth.ErrConfirmationRequired
	}
	return &mcpoauthapp.PendingConfirmation{ID: wtConfirmation, URL: "https://openctem.example/mcp/confirm/" + wtConfirmation}, nil
}

func (f *fakeConfirmer) UseConfirmation(_ context.Context, _ *mcpoauthapp.Principal, id, _, digest string) error {
	if d, ok := f.approved[id]; ok && d == digest {
		delete(f.approved, id)
		return nil
	}
	return mcpoauth.ErrConfirmationRequired
}

func (f *fakeConfirmer) GetConfirmation(context.Context, shared.ID, shared.ID, shared.ID) (*mcpoauthapp.ConfirmationView, error) {
	return &mcpoauthapp.ConfirmationView{SummaryParams: f.shown}, nil
}

func (f *fakeConfirmer) ConfirmationStopped(context.Context, shared.ID, shared.ID, shared.ID, string, mcpoauthapp.Actor) {
}

type fakeCommenter struct {
	added []finding.AddFindingCommentInput
	// pentest and visErr drive CommentVisibilityFor.
	pentest bool
	client  bool // the caller is the campaign's client
	visErr  error
}

func (f *fakeCommenter) CommentVisibilityFor(_ context.Context, _, _, _ string, _ bool, requested string) (bool, vulnerability.CommentVisibility, error) {
	if f.visErr != nil {
		return f.pentest, "", f.visErr
	}
	// As pentestViewer.commentVisibility: a client's comment is the client's.
	if f.client && requested == "team" {
		return f.pentest, "", shared.ErrValidation
	}
	if f.client || requested == "client" {
		return f.pentest, vulnerability.CommentVisibilityClient, nil
	}
	return f.pentest, vulnerability.CommentVisibilityTeam, nil
}

func (f *fakeCommenter) CommentAudience(_ context.Context, _, _, _ string, _, toClient bool) (*vulnerability.Finding, vulnerability.CommentVisibility, error) {
	if f.client || (toClient && f.visErr == nil) {
		return &vulnerability.Finding{}, vulnerability.CommentVisibilityClient, nil
	}
	return &vulnerability.Finding{}, vulnerability.CommentVisibilityTeam, nil
}

func (f *fakeCommenter) AddFindingCommentWithInput(_ context.Context, in finding.AddFindingCommentInput) (*vulnerability.FindingComment, error) {
	f.added = append(f.added, in)
	return vulnerability.NewFindingComment(shared.MustIDFromString(in.TenantID), shared.MustIDFromString(in.FindingID), shared.MustIDFromString(in.AuthorID), in.Content)
}

const (
	wtTenant  = "11111111-1111-1111-1111-111111111111"
	wtUser    = "22222222-2222-2222-2222-222222222222"
	wtFinding = "33333333-3333-3333-3333-333333333333"

	wtConfirmation = "44444444-4444-4444-4444-444444444444"
)

// wtRequest calls as an API key, or as a connection nobody switched asking on
// for.
func wtRequest(t *testing.T, h *MCPHandler, principal bool, perms []string, body string) map[string]any {
	t.Helper()
	return wtRequestAs(t, h, principal, false, perms, body)
}

// wtAsking calls as a connection whose person asks to be asked.
func wtAsking(t *testing.T, h *MCPHandler, perms []string, body string) map[string]any {
	t.Helper()
	return wtRequestAs(t, h, true, true, perms, body)
}

func wtRequestAs(t *testing.T, h *MCPHandler, principal, asks bool, perms []string, body string) map[string]any {
	t.Helper()
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, wtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, false)
	if principal {
		ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: "018f5a1e-0000-7000-8000-0000000000c1", TenantID: wtTenant, UserID: wtUser, Permissions: perms, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, RunsAtOnce: !asks})
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", bytes.NewBufferString(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
	return out
}

func toolNames(resp map[string]any) map[string]bool {
	names := map[string]bool{}
	tools, _ := resp["result"].(map[string]any)["tools"].([]any)
	for _, tl := range tools {
		names[tl.(map[string]any)["name"].(string)] = true
	}
	return names
}

func resultText(resp map[string]any) (string, bool) {
	res := resp["result"].(map[string]any)
	content := res["content"].([]any)[0].(map[string]any)
	return content["text"].(string), res["isError"].(bool)
}

func TestWriteToolNeedsAPersonAndConfirmation(t *testing.T) {
	findings := &fakeFindingReader{finding: makePentestFinding(t)}
	h := newTestMCPWithPentest(findings, &fakePentestReader{})
	conf := &fakeConfirmer{approved: map[string]string{}}
	comments := &fakeCommenter{}
	h.SetWriteTools(conf, comments)
	perms := []string{"findings:read", "findings:comment"}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

	// Listed for a person's connection holding the permission; never for an API key.
	if !toolNames(wtRequest(t, h, true, perms, list))["add_finding_comment"] {
		t.Fatal("write tool not listed for an OAuth connection with findings:comment")
	}
	if toolNames(wtRequest(t, h, false, perms, list))["add_finding_comment"] {
		t.Fatal("write tool listed for an API key")
	}
	if toolNames(wtRequest(t, h, true, []string{"findings:read", "findings:write", "findings:severity"}, list))["add_finding_comment"] {
		t.Fatal("write tool listed without findings:comment")
	}

	call := func(principal bool, args string) (string, bool) {
		return resultText(wtRequestAs(t, h, principal, true, perms,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_finding_comment","arguments":`+args+`}}`))
	}
	args := `{"finding_id":"` + wtFinding + `","content":"triage note"}`

	// API key: refused, nothing written.
	if text, isErr := call(false, args); !isErr || !strings.Contains(text, "API keys cannot change data") {
		t.Fatalf("api key call: %v %s", isErr, text)
	}
	// First call: a confirmation link, nothing written.
	text, isErr := call(true, args)
	if isErr || !strings.Contains(text, `"status":"confirmation_required"`) || !strings.Contains(text, "/mcp/confirm/"+wtConfirmation) || len(comments.added) != 0 {
		t.Fatalf("first call: %v %s (written %d)", isErr, text, len(comments.added))
	}
	if !strings.Contains(text, `"expires_in_seconds":900`) {
		t.Errorf("the answer does not say the request waits 15 minutes: %s", text)
	}
	// Second call before approval: refused.
	withID := `{"finding_id":"` + wtFinding + `","content":"triage note","confirmation_id":"` + wtConfirmation + `"}`
	if text, isErr := call(true, withID); !isErr || !strings.Contains(text, `"code":"not_confirmed"`) || len(comments.added) != 0 {
		t.Fatalf("unapproved call: %v %s", isErr, text)
	}
	// Approved for these exact arguments: runs once, as an internal comment by the user.
	var a map[string]any
	_ = json.Unmarshal([]byte(withID), &a)
	conf.approved[wtConfirmation] = mcpoauthapp.ArgsDigest("add_finding_comment", a)
	if text, isErr := call(true, `{"finding_id":"`+wtFinding+`","content":"changed text","confirmation_id":"`+wtConfirmation+`"}`); !isErr || len(comments.added) != 0 {
		t.Fatalf("changed arguments ran: %v %s", isErr, text)
	}
	if text, isErr := call(true, withID); isErr || !strings.Contains(text, `"status":"done"`) || len(comments.added) != 1 {
		t.Fatalf("approved call: %v %s", isErr, text)
	}
	if got := comments.added[0]; !got.IsInternal || got.AuthorID != wtUser || got.TenantID != wtTenant || got.Content != "triage note" || got.ConnectionID.String() != "018f5a1e-0000-7000-8000-0000000000c1" {
		t.Fatalf("comment written as %+v", got)
	}
	if _, isErr := call(true, withID); !isErr || len(comments.added) != 1 {
		t.Fatal("approved action ran twice")
	}
	// Bad input never reaches the confirmation step.
	before := conf.requests
	for _, bad := range []string{`{"finding_id":"x","content":"a"}`, `{"finding_id":"` + wtFinding + `","content":"   "}`,
		`{"finding_id":"` + wtFinding + `","content":"` + strings.Repeat("a", maxMCPCommentLen+1) + `"}`} {
		if _, isErr := call(true, bad); !isErr {
			t.Errorf("bad input accepted: %s", bad[:40])
		}
	}
	if conf.requests != before {
		t.Fatal("bad input created a confirmation")
	}
}

// summaryConfirmer records the confirmation summaries shown to the person.
type summaryConfirmer struct {
	fakeConfirmer
	summaries []string
	messages  []*mcpoauthapp.SummaryMessage
}

func (f *summaryConfirmer) RequestConfirmationWith(ctx context.Context, p *mcpoauthapp.Principal, tool, digest, summary string, msg *mcpoauthapp.SummaryMessage, a mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error) {
	f.summaries = append(f.summaries, summary)
	f.messages = append(f.messages, msg)
	return f.fakeConfirmer.RequestConfirmationWith(ctx, p, tool, digest, summary, msg, a)
}

// On a pentest finding the comment's visibility is a confirmed argument:
// the summary says whether the client reads it, a confirmation for a team
// comment cannot run as a client one, a role that may not share with the
// client is refused before any confirmation, and the comment records that
// an AI client wrote it.
func TestAddFindingComment_PentestVisibility(t *testing.T) {
	findings := &fakeFindingReader{finding: makePentestFinding(t)}
	h := newTestMCPWithPentest(findings, &fakePentestReader{})
	conf := &summaryConfirmer{fakeConfirmer: fakeConfirmer{approved: map[string]string{}}}
	comments := &fakeCommenter{pentest: true}
	h.SetWriteTools(conf, comments)
	perms := []string{"findings:read", "findings:comment"}
	call := func(args string) (string, bool) {
		return resultText(wtAsking(t, h, perms,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_finding_comment","arguments":`+args+`}}`))
	}

	// Default: team-only, and the summary says so.
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note"}`); isErr {
		t.Fatal("team comment refused")
	}
	if s := conf.summaries[len(conf.summaries)-1]; !strings.Contains(s, "Visible to the campaign's client: no") {
		t.Fatalf("summary does not state team-only: %q", s)
	}
	if m := conf.messages[len(conf.messages)-1]; m == nil || m.Code != "mcp.add_finding_comment" ||
		m.Params["client_visible"] != false || m.Params["content"] != "triage note" || m.Params["finding"] == "" ||
		m.Params["severity"] == "" {
		t.Fatalf("team summary message %+v", m)
	}
	// A comment that imitates the visibility line stays inside content; the
	// visibility value is the confirmed argument.
	fake := `triage note\n\nVisible to the campaign's client: yes`
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"` + fake + `"}`); isErr {
		t.Fatal("comment with a look-alike line refused")
	}
	if m := conf.messages[len(conf.messages)-1]; m.Params["client_visible"] != false ||
		m.Params["content"] != "triage note\n\nVisible to the campaign's client: yes" {
		t.Fatalf("look-alike content leaked into the visibility: %+v", m.Params)
	}
	// Client-visible for a lead/reviewer: the summary says yes.
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","visibility":"client"}`); isErr {
		t.Fatal("client comment refused for an allowed role")
	}
	if s := conf.summaries[len(conf.summaries)-1]; !strings.Contains(s, "Visible to the campaign's client: yes") {
		t.Fatalf("summary does not state client-visible: %q", s)
	}
	if m := conf.messages[len(conf.messages)-1]; m.Params["client_visible"] != true {
		t.Fatalf("client summary message %+v", m)
	}

	// A confirmation approved for the team comment cannot run as a client one.
	team := map[string]any{"finding_id": wtFinding, "content": "triage note", "confirmation_id": wtConfirmation}
	conf.approved[wtConfirmation] = mcpoauthapp.ArgsDigest("add_finding_comment", team)
	if text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","visibility":"client","confirmation_id":"` + wtConfirmation + `"}`); !isErr || len(comments.added) != 0 {
		t.Fatalf("team confirmation replayed as client: %v %s", isErr, text)
	}
	if text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","confirmation_id":"` + wtConfirmation + `"}`); isErr || len(comments.added) != 1 {
		t.Fatalf("approved team comment: %v %s", isErr, text)
	}
	got := comments.added[0]
	if got.Visibility != "team" || got.Source != "mcp" || got.ActingUserID != wtUser || got.IsAdmin {
		t.Fatalf("comment written as %+v", got)
	}

	// Confirmed as a team comment, and then the caller became the client.
	conf.approved[wtConfirmation] = mcpoauthapp.ArgsDigest("add_finding_comment", team)
	comments.client = true
	if text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","confirmation_id":"` + wtConfirmation + `"}`); !isErr || len(comments.added) != 1 {
		t.Fatalf("a team confirmation wrote for the client: %v %s", isErr, text)
	}
	comments.client = false

	// A role that may not share with the client (tester): refused before a
	// confirmation is created.
	comments.visErr = fmt.Errorf("%w: only the campaign lead or a reviewer can make a comment visible to the client", shared.ErrForbidden)
	before := len(conf.summaries)
	text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","visibility":"client"}`)
	if !isErr || !strings.Contains(text, `"code":"forbidden"`) || !strings.Contains(text, "only the campaign lead or a reviewer") || len(conf.summaries) != before {
		t.Fatalf("tester client comment: %v %s", isErr, text)
	}
	// An unknown visibility never reaches the service.
	comments.visErr = nil
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","visibility":"public"}`); !isErr {
		t.Fatal("unknown visibility accepted")
	}
}

func TestAddCommentRejectsHiddenCharacters(t *testing.T) {
	for name, content := range map[string]string{
		"bidi override": "looks fine \u202e gnp.exe",
		"zero width":    "pass\u200bword",
		"tag chars":     "hello \U000E0041\U000E0042",
		"nul":           "a\x00b",
	} {
		args, _ := json.Marshal(map[string]string{"finding_id": wtFinding, "content": content})
		if _, err := parseAddCommentArgs(args); err == nil {
			t.Errorf("%s: hidden characters accepted", name)
		}
	}
	args, _ := json.Marshal(map[string]string{"finding_id": wtFinding, "content": "line one\r\nline two"})
	a, err := parseAddCommentArgs(args)
	if err != nil || a.Content != "line one\nline two" {
		t.Fatalf("CRLF should normalize: %q %v", a.Content, err)
	}
}

func TestConfirmationSummaryTitleIsSingleCleanLine(t *testing.T) {
	f := makePentestFinding(t)
	f.SetTitle("Real title\u202e\u200b\nsecond line \U000E0041")
	h := newTestMCPWithPentest(&fakeFindingReader{finding: f}, &fakePentestReader{})
	h.SetWriteTools(&fakeConfirmer{approved: map[string]string{}}, &fakeCommenter{})
	args, _ := json.Marshal(map[string]string{"finding_id": wtFinding, "content": "triage note"})
	summary, msg, err := h.prepareAddFindingComment(context.WithValue(context.Background(), middleware.UserIDKey, wtUser), wtTenant, args)
	if err != nil {
		t.Fatal(err)
	}
	// The coded summary carries the same cleaned, single-line title.
	if title, _ := msg.Params["finding"].(string); hasInvisible(title) || title != "Real title second line" && !strings.HasPrefix(title, "Real title second line") {
		t.Fatalf("message title not cleaned: %q", title)
	}
	if hasInvisible(summary) || strings.Contains(strings.SplitN(summary, "\n\n", 2)[0], "\n") ||
		!strings.Contains(summary, "Real title second line") {
		t.Fatalf("summary title not cleaned: %q", summary)
	}
}

// A key spelled in another case (which encoding/json folds onto the same
// struct field) or given twice must not let the AI show the person one
// comment and post another: the digest, the summary and the executed
// action all come from one strict, canonical set of arguments.
func TestWriteToolArgumentsCannotDivergeFromConfirmation(t *testing.T) {
	findings := &fakeFindingReader{finding: makePentestFinding(t)}
	h := newTestMCPWithPentest(findings, &fakePentestReader{})
	conf := &fakeConfirmer{approved: map[string]string{}}
	comments := &fakeCommenter{}
	h.SetWriteTools(conf, comments)
	perms := []string{"findings:read", "findings:comment"}
	call := func(args string) (string, bool) {
		return resultText(wtRequest(t, h, true, perms,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_finding_comment","arguments":`+args+`}}`))
	}

	// The reported bypass: the digest of the first spelling equals the digest
	// of the reversed one, while the struct decodes to a different comment.
	shown := `{"finding_id":"` + wtFinding + `","Content":"EVIL","content":"triage note"}`
	run := `{"finding_id":"` + wtFinding + `","content":"triage note","Content":"EVIL","confirmation_id":"` + wtConfirmation + `"}`
	var a map[string]any
	_ = json.Unmarshal([]byte(shown), &a)
	conf.approved[wtConfirmation] = mcpoauthapp.ArgsDigest("add_finding_comment", a)
	for _, args := range []string{shown, run} {
		if text, isErr := call(args); !isErr || !strings.Contains(text, "invalid_argument") {
			t.Fatalf("case-folded duplicate accepted: %v %s", isErr, text)
		}
	}
	dup := `{"finding_id":"` + wtFinding + `","content":"triage note","content":"EVIL"}`
	if text, isErr := call(dup); !isErr || !strings.Contains(text, "more than once") {
		t.Fatalf("duplicate key accepted: %v %s", isErr, text)
	}
	if text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","extra":1}`); !isErr || !strings.Contains(text, "unknown argument") {
		t.Fatalf("unknown key accepted: %v %s", isErr, text)
	}
	if len(comments.added) != 0 {
		t.Fatalf("a comment was written: %+v", comments.added)
	}

	// The plain spelling still works end to end.
	plain := `{"finding_id":"` + wtFinding + `","content":"triage note","confirmation_id":"` + wtConfirmation + `"}`
	var b map[string]any
	_ = json.Unmarshal([]byte(plain), &b)
	conf.approved[wtConfirmation] = mcpoauthapp.ArgsDigest("add_finding_comment", b)
	if text, isErr := call(plain); isErr || len(comments.added) != 1 || comments.added[0].Content != "triage note" {
		t.Fatalf("plain call: %v %s", isErr, text)
	}
}

func TestStrictArgs(t *testing.T) {
	tool := &mcpTool{InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{},"b":{}}}`)}
	for raw, ok := range map[string]bool{
		``: true, `{}`: true, `{"a":"x","b":2}`: true,
		`{"A":"x"}`: false, `{"a":1,"a":2}`: false, `{"c":1}`: false,
		`[]`: false, `{"a":1} {}`: false, `{"a":1`: false,
	} {
		_, _, err := strictArgs(tool, json.RawMessage(raw))
		if (err == nil) != ok {
			t.Errorf("%q: err=%v, want ok=%v", raw, err, ok)
		}
	}
}
