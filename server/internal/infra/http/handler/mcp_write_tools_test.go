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
		ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser, Permissions: perms, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, RunsAtOnce: !asks})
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
	conf := &fakeConfirmer{}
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
	if isErr || !strings.Contains(text, `"status":"confirmation_required"`) || !strings.Contains(text, "/mcp/confirm/"+conf.last) || len(comments.added) != 0 {
		t.Fatalf("first call: %v %s (written %d)", isErr, text, len(comments.added))
	}
	if !strings.Contains(text, `"expires_in_seconds":900`) {
		t.Errorf("the answer does not say the request waits 15 minutes: %s", text)
	}
	// The press runs it once, as an internal comment by the user.
	if _, err := conf.press(h); err != nil || len(comments.added) != 1 {
		t.Fatalf("press: %v, %d written", err, len(comments.added))
	}
	if got := comments.added[0]; !got.IsInternal || got.AuthorID != wtUser || got.TenantID != wtTenant || got.Content != "triage note" || got.ConnectionID.String() != wtGrant {
		t.Fatalf("comment written as %+v", got)
	}
	if _, err := conf.press(h); err == nil || len(comments.added) != 1 {
		t.Fatal("a confirmed action ran twice")
	}
	// Bad input never reaches the confirmation step.
	before := len(conf.rows)
	for _, bad := range []string{`{"finding_id":"x","content":"a"}`, `{"finding_id":"` + wtFinding + `","content":"   "}`,
		`{"finding_id":"` + wtFinding + `","content":"` + strings.Repeat("a", maxMCPCommentLen+1) + `"}`} {
		if _, isErr := call(true, bad); !isErr {
			t.Errorf("bad input accepted: %s", bad[:40])
		}
	}
	if len(conf.rows) != before {
		t.Fatal("bad input created a confirmation")
	}
}

// On a pentest finding the comment's visibility is a confirmed argument:
// the summary says whether the client reads it, a comment confirmed for the
// team is never written for the client, a role that may not share with the
// client is refused before any confirmation, and the comment records that
// an AI client wrote it.
func TestAddFindingComment_PentestVisibility(t *testing.T) {
	findings := &fakeFindingReader{finding: makePentestFinding(t)}
	h := newTestMCPWithPentest(findings, &fakePentestReader{})
	conf := &fakeConfirmer{}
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
	if s := conf.shown().Summary; !strings.Contains(s, "Visible to the campaign's client: no") {
		t.Fatalf("summary does not state team-only: %q", s)
	}
	if m := conf.shown(); m.SummaryCode != "mcp.add_finding_comment" ||
		m.SummaryParams["client_visible"] != false || m.SummaryParams["content"] != "triage note" || m.SummaryParams["finding"] == "" ||
		m.SummaryParams["severity"] == "" {
		t.Fatalf("team summary message %+v", m)
	}
	// A comment that imitates the visibility line stays inside content; the
	// visibility value is the confirmed argument.
	fake := `triage note\n\nVisible to the campaign's client: yes`
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"` + fake + `"}`); isErr {
		t.Fatal("comment with a look-alike line refused")
	}
	if m := conf.shown(); m.SummaryParams["client_visible"] != false ||
		m.SummaryParams["content"] != "triage note\n\nVisible to the campaign's client: yes" {
		t.Fatalf("look-alike content leaked into the visibility: %+v", m.SummaryParams)
	}
	// Client-visible for a lead/reviewer: the summary says yes.
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","visibility":"client"}`); isErr {
		t.Fatal("client comment refused for an allowed role")
	}
	if s := conf.shown().Summary; !strings.Contains(s, "Visible to the campaign's client: yes") {
		t.Fatalf("summary does not state client-visible: %q", s)
	}
	if m := conf.shown(); m.SummaryParams["client_visible"] != true {
		t.Fatalf("client summary message %+v", m)
	}

	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note"}`); isErr {
		t.Fatal("team comment refused")
	}
	if _, err := conf.press(h); err != nil || len(comments.added) != 1 {
		t.Fatalf("press on a team comment: %v", err)
	}
	got := comments.added[0]
	if got.Visibility != "team" || got.Source != "mcp" || got.ActingUserID != wtUser || got.IsAdmin {
		t.Fatalf("comment written as %+v", got)
	}

	// Shown as a team comment, and then the caller became the client.
	if _, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note"}`); isErr {
		t.Fatal("team comment refused")
	}
	comments.client = true
	if _, err := conf.press(h); err == nil || len(comments.added) != 1 {
		t.Fatal("a comment confirmed for the team was written for the client")
	}
	comments.client = false

	// A role that may not share with the client (tester): refused before a
	// confirmation is created.
	comments.visErr = fmt.Errorf("%w: only the campaign lead or a reviewer can make a comment visible to the client", shared.ErrForbidden)
	before := len(conf.rows)
	text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note","visibility":"client"}`)
	if !isErr || !strings.Contains(text, `"code":"forbidden"`) || !strings.Contains(text, "only the campaign lead or a reviewer") || len(conf.rows) != before {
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
	h.SetWriteTools(&fakeConfirmer{}, &fakeCommenter{})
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
	conf := &fakeConfirmer{}
	comments := &fakeCommenter{}
	h.SetWriteTools(conf, comments)
	perms := []string{"findings:read", "findings:comment"}
	call := func(args string) (string, bool) {
		return resultText(wtAsking(t, h, perms,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_finding_comment","arguments":`+args+`}}`))
	}

	// The reported bypass: the digest of the first spelling equals the digest
	// of the reversed one, while the struct decodes to a different comment.
	shown := `{"finding_id":"` + wtFinding + `","Content":"EVIL","content":"triage note"}`
	run := `{"finding_id":"` + wtFinding + `","content":"triage note","Content":"EVIL"}`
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

	if len(conf.rows) != 0 {
		t.Fatal("a confirmation was created")
	}

	// The plain spelling still works end to end.
	if text, isErr := call(`{"finding_id":"` + wtFinding + `","content":"triage note"}`); isErr {
		t.Fatalf("plain call: %s", text)
	}
	if _, err := conf.press(h); err != nil || len(comments.added) != 1 || comments.added[0].Content != "triage note" {
		t.Fatalf("plain press: %v", err)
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

// A comment and a pentest draft are shown as Markdown, so the tools that
// write them say so.
func TestWritingToolsSayMarkdown(t *testing.T) {
	h := &MCPHandler{}
	var comment struct {
		Properties struct {
			Content struct {
				Description string `json:"description"`
			} `json:"content"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(h.buildWriteTools()[0].InputSchema, &comment); err != nil {
		t.Fatal(err)
	}
	if got := comment.Properties.Content.Description; !strings.Contains(got, "Markdown") {
		t.Errorf("add_finding_comment content is not said to be Markdown: %q", got)
	}
	draft := h.buildPentestDraftTool().Description
	if !strings.Contains(draft, "Markdown") || strings.Contains(draft, "plain text") {
		t.Errorf("draft_pentest_finding does not say Markdown: %q", draft)
	}
}
