package routes

// The person a finding is assigned to sees that finding (docs/architecture/
// authorization-matrix.md, "Being assigned grants view of the assigned item"):
// the reads about it answer them, over REST and over MCP, without the asset,
// the asset's other findings, a hidden private-program asset or a pentest
// campaign they are not on. Changing it is not opened by these reads.
// Requires DATABASE_URL.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	attachmentdom "github.com/openctemio/openctem/server/pkg/domain/attachment"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type noEvidence struct{}

func (noEvidence) Upload(context.Context, integration.UploadInput) (*attachmentdom.Attachment, error) {
	return nil, errors.New("not used")
}
func (noEvidence) ListByContext(context.Context, shared.ID, string, string) ([]*attachmentdom.Attachment, error) {
	return nil, nil
}
func (noEvidence) Download(context.Context, string, string) (io.ReadCloser, string, string, error) {
	return nil, "", "", errors.New("not used")
}
func (noEvidence) Delete(context.Context, string, string) error { return errors.New("not used") }

// avReads are the reads about one finding, by the path under it.
var avReads = []string{ //nolint:gochecknoglobals // test table
	"/transitions", "/verification", "/comments", "/kept-open", "/decision-reviews",
	"/approvals/policy", "/approvals/policy?status=accepted", "/duplicate-candidates",
}

type avHarness struct {
	*rvHarness
	perms []string
}

func newAssigneeViewHarness(t *testing.T) *avHarness {
	t.Helper()
	h := &avHarness{rvHarness: newReviewerHarness(t), perms: []string{
		permission.FindingsRead.String(), permission.FindingsTriage.String(), permission.FindingsStatus.String(),
		permission.FindingsWrite.String(), permission.FindingsComment.String(), permission.FindingsFixApply.String(),
		permission.FindingsVerify.String(), permission.FindingsApprove.String(),
	}}
	h.vuln.SetCommentRepository(postgres.NewFindingCommentRepository(&postgres.DB{DB: h.db}))
	h.vuln.SetEvidenceStore(noEvidence{})
	return h
}

func (h *avHarness) assign(finding, user shared.ID) {
	h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, finding.String(), user.String())
}

func (h *avHarness) read(user shared.ID, finding shared.ID, path string) (int, string) {
	h.t.Helper()
	return h.doPerms(user, h.perms, http.MethodGet, "/api/v1/findings/"+finding.String()+path, nil)
}

// mcp calls one MCP tool as user and returns the text of the answer and
// whether it is an error.
func (h *avHarness) mcp(user shared.ID, tool string, finding shared.ID) (string, bool) {
	h.t.Helper()
	srv := h.dsAuth(http.HandlerFunc(handler.NewMCPHandler(h.vuln, nil, nil, nil, nil, nil, nil, logger.NewNop()).ServeHTTP))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":{"finding_id":"`+finding.String()+`"}}}`))
	req.Header.Set("X-Test-User", user.String())
	req.Header.Set("X-Test-Perms", strings.Join(h.perms, ","))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var out struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Result.Content) == 0 {
		h.t.Fatalf("%s = %d %.300s", tool, rec.Code, rec.Body.String())
	}
	return out.Result.Content[0].Text, out.Result.IsError
}

// refused asserts every read of the finding, over REST, the service and MCP,
// answers user as it answers for a finding that does not exist.
func (h *avHarness) refused(user, finding shared.ID, why string) {
	h.t.Helper()
	missing := shared.NewID()
	for _, path := range avReads {
		code, body := h.read(user, finding, path)
		missingCode, missingBody := h.read(user, missing, path)
		if code != http.StatusNotFound || code != missingCode || avError(body) != avError(missingBody) {
			h.t.Errorf("%s: GET %s = %d %.200s, want the answer of a missing finding (%d %.200s)",
				why, path, code, body, missingCode, missingBody)
		}
	}
	if _, err := h.vuln.ListFindingEvidence(callerCtx(user, false), finding.String(), h.tenant.String()); err == nil {
		h.t.Errorf("%s: the evidence list answered", why)
	}
	for _, tool := range []string{"get_finding", "list_finding_transitions"} {
		text, isErr := h.mcp(user, tool, finding)
		missingText, _ := h.mcp(user, tool, missing)
		if !isErr || text != missingText {
			h.t.Errorf("%s: MCP %s = %v %.200s, want %.200s", why, tool, isErr, text, missingText)
		}
	}
}

// avError is the error of a REST answer without the request's own fields.
func avError(body string) string {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal([]byte(body), &e)
	return e.Code + " " + e.Message
}

func TestAssigneeView_ReadsOfTheAssignedFinding(t *testing.T) {
	h := newAssigneeViewHarness(t)
	sam, fb := h.memberStrict, h.findingB

	h.refused(sam, fb, "not assigned")
	h.assign(fb, sam)
	h.assign(h.findingA, h.ownerB) // somebody else's

	for _, path := range avReads {
		if code, body := h.read(sam, fb, path); code != http.StatusOK {
			t.Errorf("assignee GET %s = %d %.200s, want 200", path, code, body)
		}
	}
	if _, err := h.vuln.ListFindingEvidence(callerCtx(sam, false), fb.String(), h.tenant.String()); err != nil {
		t.Errorf("assignee evidence list: %v", err)
	}
	for _, tool := range []string{"get_finding", "list_finding_transitions"} {
		if text, isErr := h.mcp(sam, tool, fb); isErr {
			t.Errorf("assignee MCP %s: %.200s", tool, text)
		}
	}
	// The candidates come from the asset, which the assignee does not hold.
	if _, body := h.read(sam, fb, "/duplicate-candidates"); strings.Contains(body, h.findingB2.String()) {
		t.Errorf("assignee duplicate candidates name the asset's other finding: %.300s", body)
	}

	// Which moves they may make comes from their own rights.
	code, body := h.doPerms(sam, []string{permission.FindingsRead.String()}, http.MethodGet,
		"/api/v1/findings/"+fb.String()+"/transitions", nil)
	var moves transitionsBody
	if code != http.StatusOK || json.Unmarshal([]byte(body), &moves) != nil || len(moves.Transitions) == 0 {
		t.Fatalf("read-only assignee transitions = %d %.300s", code, body)
	}
	for _, m := range moves.Transitions {
		if m.Allowed {
			t.Errorf("read-only assignee may move to %s", m.To)
		}
	}

	// The asset, its other finding and somebody else's finding stay closed.
	if code, _ := h.read(sam, fb, ""); code != http.StatusOK {
		t.Errorf("assignee GET finding = %d", code)
	}
	if code, body := h.doPerms(sam, h.perms, http.MethodGet, "/api/v1/assets/"+h.assetB.String()+"/findings", nil); strings.Contains(body, h.findingB2.String()) {
		t.Errorf("assignee reads the asset's findings: %d %.300s", code, body)
	}
	h.refused(sam, h.findingB2, "the asset's other finding")
	h.refused(sam, h.findingA, "assigned to somebody else")

	// A change still takes the asset: opening the reads opens no write.
	p := "/api/v1/findings/" + fb.String()
	for _, w := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPatch, "/status", map[string]any{"status": "in_progress"}},
		{http.MethodPut, "/tags", map[string]any{"tags": []string{"x"}}},
		{http.MethodDelete, "/kept-open", nil},
		{http.MethodPost, "/decision-reviews/keep", map[string]any{"note": "keep the decision"}},
	} {
		if code, body := h.doPerms(sam, h.perms, w.method, p+w.path, w.body); code != http.StatusNotFound {
			t.Errorf("assignee %s %s = %d %.200s, want 404", w.method, w.path, code, body)
		}
	}

	// A pentest finding keeps its campaign rule.
	h.assign(h.findingP, sam)
	h.refused(sam, h.findingP, "pentest, not on the campaign")

	// A private program's hidden asset keeps its finding hidden.
	program := shared.NewID()
	h.exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, h.assetB.String())
	h.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility) VALUES ($1, $2, 'av-p', repeat('a', 64), 'private')`,
		program.String(), h.tenant.String())
	h.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		h.tenant.String(), h.assetB.String(), program.String())
	h.refused(sam, fb, "hidden private-program asset")
	h.exec(`UPDATE assets SET program_only = FALSE WHERE id = $1`, h.assetB.String())

	// Unassigned: the reads go at once.
	h.exec(`UPDATE findings SET assigned_to = NULL WHERE id = $1`, fb.String())
	h.refused(sam, fb, "no longer assigned")
}
