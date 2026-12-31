package routes

// The person a finding is assigned to may work on it (docs/architecture/
// authorization-matrix.md, "Being assigned grants view of the assigned item"):
// by id as in bulk, and their role still decides which moves. Being assigned
// opens neither the asset nor the asset's other findings. Requires
// DATABASE_URL.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	attachmentdom "github.com/openctemio/openctem/server/pkg/domain/attachment"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// memEvidence keeps the evidence of a test in memory.
type memEvidence struct{ rows []*attachmentdom.Attachment }

func (m *memEvidence) Upload(_ context.Context, in integration.UploadInput) (*attachmentdom.Attachment, error) {
	tid, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return nil, err
	}
	uid, err := shared.IDFromString(in.UploadedBy)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(in.Reader)
	if err != nil {
		return nil, err
	}
	att := attachmentdom.NewAttachment(tid, in.Filename, in.ContentType, int64(len(body)), "mem", uid, in.ContextType, in.ContextID)
	m.rows = append(m.rows, att)
	return att, nil
}

func (m *memEvidence) ListByContext(_ context.Context, tid shared.ID, kind, id string) ([]*attachmentdom.Attachment, error) {
	var out []*attachmentdom.Attachment
	for _, a := range m.rows {
		if a.TenantID() == tid && a.ContextType() == kind && a.ContextID() == id {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *memEvidence) Download(context.Context, string, string) (io.ReadCloser, string, string, error) {
	return io.NopCloser(bytes.NewReader([]byte("{}"))), "application/json", "n.json", nil
}

func (m *memEvidence) Delete(context.Context, string, string) error { return errors.New("not used") }

// onB inserts a finding on B1, which sam does not hold, assigned to user
// (zero = nobody).
func (h *avHarness) onB(status string, user shared.ID) shared.ID {
	seed := status
	if status == string(vulnerability.FindingStatusDuplicate) {
		seed = "new" // a duplicate is stored with its target
	}
	f := h.addFindingOnA(seed, "av")
	if seed != status {
		h.exec(`UPDATE findings SET status = $2, duplicate_of = $3 WHERE id = $1`, f.String(), status, h.findingA.String())
	}
	h.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, f.String(), h.assetB.String())
	if !user.IsZero() {
		h.assign(f, user)
	}
	return f
}

type avRole struct {
	name                      string
	verify, fixApply, approve bool
}

var avRoles = []avRole{ //nolint:gochecknoglobals // test table
	{name: "status"},
	{name: "status+fix_apply", fixApply: true},
	{name: "status+verify", verify: true},
	{name: "status+approve", approve: true},
	{name: "status+fix_apply+verify+approve", fixApply: true, verify: true, approve: true},
}

const avNote = "Fixed in the new release and checked by hand on the host."

func (h *avHarness) byID(user, f shared.ID, to vulnerability.FindingStatus, r avRole, status bool) error {
	_, err := h.vuln.UpdateFindingStatus(callerCtx(user, false), f.String(), h.tenant.String(), finding.UpdateFindingStatusInput{
		Status: string(to), Resolution: avNote, ActorID: user.String(), WithoutStatusPermission: !status,
		HasVerifyPermission: r.verify, HasFixApplyPermission: r.fixApply, HasApprovePermission: r.approve,
	})
	return err
}

// The assignee gets one answer for a move, by id and in bulk, and it is the
// move the list of transitions offers.
func TestAssigneeWork_ByIDAsInBulk(t *testing.T) {
	h := newAssigneeViewHarness(t)
	sam := h.memberStrict

	moved := 0
	for _, r := range avRoles {
		for _, from := range vulnerability.AllFindingStatuses() {
			one := h.onB(string(from), sam)
			offered, _, err := h.vuln.ListFindingTransitions(callerCtx(sam, false), h.tenant.String(), one.String(), sam.String(),
				finding.TransitionPermissions{Status: true, Verify: r.verify, FixApply: r.fixApply, Approve: r.approve})
			if err != nil {
				t.Fatalf("%s from %s: transitions: %v", r.name, from, err)
			}
			direct := map[vulnerability.FindingStatus]bool{}
			for _, d := range offered {
				direct[d.To] = d.Allowed && d.Mode == vulnerability.TransitionDirect
			}
			for _, to := range vulnerability.AllFindingStatuses() {
				if from == to {
					continue
				}
				single, bulk := h.onB(string(from), sam), h.onB(string(from), sam)
				singleOK := h.byID(sam, single, to, r, true) == nil
				res, err := h.vuln.BulkUpdateFindingsStatus(callerCtx(sam, false), h.tenant.String(), finding.BulkUpdateStatusInput{
					FindingIDs: []string{bulk.String()}, Status: string(to), Resolution: avNote, ActorID: sam.String(),
					HasStatusPermission: true, HasVerifyPermission: r.verify, HasFixApplyPermission: r.fixApply,
					HasApprovePermission: r.approve,
				})
				bulkOK := err == nil && res.Updated == 1
				if singleOK != bulkOK {
					t.Errorf("%s %s -> %s: by id %v, bulk %v", r.name, from, to, singleOK, bulkOK)
				}
				if singleOK != direct[to] {
					t.Errorf("%s %s -> %s: by id %v, offered %v", r.name, from, to, singleOK, direct[to])
				}
				if singleOK {
					moved++
				}
			}
		}
	}
	if moved == 0 {
		t.Fatal("the assignee made no move")
	}

	// findings:fix_apply alone starts and claims the assignee's own fix.
	f := h.onB("confirmed", sam)
	only := avRole{fixApply: true}
	if err := h.byID(sam, f, vulnerability.FindingStatusInProgress, only, false); err != nil {
		t.Errorf("fix_apply assignee starts the fix: %v", err)
	}
	if err := h.byID(sam, f, vulnerability.FindingStatusFixApplied, only, false); err != nil {
		t.Errorf("fix_apply assignee claims the fix: %v", err)
	}
	if err := h.byID(sam, h.onB("new", sam), vulnerability.FindingStatusConfirmed, only, false); err == nil {
		t.Error("fix_apply assignee confirmed a finding")
	}
}

// work runs every by-id change the assignee may make as user and returns the
// error of each by name (a REST 404 is shared.ErrNotFound).
func (h *avHarness) work(user, f shared.ID) map[string]error {
	h.t.Helper()
	rest := func(method, path string, body any, ok int) error {
		h.t.Helper()
		code, raw := h.doPerms(user, h.perms, method, path, body)
		if code == ok {
			return nil
		}
		if code == http.StatusNotFound {
			return shared.ErrNotFound
		}
		h.t.Errorf("%s %s = %d %.300s", method, path, code, raw)
		return errors.New(raw)
	}
	// A comment of somebody else on the finding, to react to (none when the
	// finding does not exist).
	comment := shared.NewID()
	h.exec(`INSERT INTO finding_comments (id, finding_id, author_id, content, tenant_id)
		SELECT $1, id, $3, 'note', tenant_id FROM findings WHERE id = $2`, comment.String(), f.String(), h.ownerB.String())
	ctx, tenant := callerCtx(user, false), h.tenant.String()
	_, evidence := h.vuln.AddFindingEvidence(ctx, finding.AddEvidenceInput{
		FindingID: f.String(), TenantID: tenant, UserID: user.String(), Description: "proof of the fix",
	})
	react := finding.CommentReactionInput{
		TenantID: tenant, CommentID: comment.String(), UserID: user.String(), ActingUserID: user.String(), Emoji: "\U0001F44D",
	}
	_, add := h.vuln.AddCommentReaction(ctx, react)
	_, remove := h.vuln.RemoveCommentReaction(ctx, react)
	return map[string]error{
		"status": rest(http.MethodPatch, "/api/v1/findings/"+f.String()+"/status",
			map[string]any{"status": "confirmed"}, http.StatusOK),
		"request": rest(http.MethodPost, "/api/v1/findings/"+f.String()+"/approvals", map[string]any{
			"requested_status": "false_positive", "closure_reason": "vulnerable_code_not_present", "justification": avNote,
		}, http.StatusCreated),
		"evidence": evidence, "reaction": add, "reaction removed": remove,
	}
}

// Who may work on a finding they do not hold the asset of: its assignee, and
// nobody else; and only the work listed.
func TestAssigneeWork_OnlyTheAssignee(t *testing.T) {
	h := newAssigneeViewHarness(t)
	sam := h.memberStrict
	h.vuln.SetEvidenceStore(&memEvidence{})
	h.vuln.SetCommentReactionRepository(postgres.NewCommentReactionRepository(&postgres.DB{DB: h.db}))
	h.perms = append(h.perms, permission.FindingsAssign.String(), permission.FindingsSeverity.String(),
		permission.FindingsDelete.String())

	fb := h.onB("new", sam)
	for name, err := range h.work(sam, fb) {
		if err != nil {
			t.Errorf("assignee %s: %v", name, err)
		}
	}

	// What being assigned does not give.
	p := "/api/v1/findings/" + fb.String()
	for _, w := range []struct {
		method, path string
		body         any
	}{
		{http.MethodDelete, "", nil},
		{http.MethodPost, "/duplicates", map[string]any{"finding_id": h.findingA.String()}},
		{http.MethodPost, "/assign", map[string]any{"user_id": h.ownerB.String()}},
		{http.MethodPost, "/unassign", nil},
		{http.MethodPost, "/verify", nil},
		{http.MethodPut, "/tags", map[string]any{"tags": []string{"x"}}},
		{http.MethodPatch, "/severity", map[string]any{"severity": "low", "reason": avNote}},
		{http.MethodPut, "/bounty-report", map[string]any{}},
		{http.MethodDelete, "/kept-open", nil},
		{http.MethodPost, "/decision-reviews/keep", map[string]any{"note": "keep the decision"}},
	} {
		if code, body := h.doPerms(sam, h.perms, w.method, p+w.path, w.body); code != http.StatusNotFound {
			t.Errorf("assignee %s %s = %d %.200s, want 404", w.method, w.path, code, body)
		}
	}
	notes, err := h.vuln.ListFindingEvidence(callerCtx(sam, false), fb.String(), h.tenant.String())
	if err != nil || len(notes) != 1 {
		t.Fatalf("evidence = %d %v", len(notes), err)
	}
	if err := h.vuln.DeleteFindingEvidence(callerCtx(sam, false), fb.String(), h.tenant.String(), notes[0].ID); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("assignee deletes evidence = %v, want not found", err)
	}

	stays404 := func(who string, user, f shared.ID) {
		t.Helper()
		for name, err := range h.work(user, f) {
			if !errors.Is(err, shared.ErrNotFound) {
				t.Errorf("%s: %s = %v, want not found", who, name, err)
			}
		}
	}
	stays404("a missing finding", sam, shared.NewID())
	stays404("assigned to somebody else", sam, h.onB("new", h.ownerB))
	stays404("the asset's other finding", sam, h.findingB2)

	former := h.onB("new", sam)
	h.exec(`UPDATE findings SET assigned_to = NULL WHERE id = $1`, former.String())
	stays404("former assignee", sam, former)

	// A person of another organization, even where named as the assignee.
	outsider := shared.NewID()
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'outsider')`, outsider.String(), outsider.String()+"@av.test")
	stays404("another organization", outsider, h.onB("new", sam))

	// A pentest finding is its campaign's, assigned or not.
	h.assign(h.findingP, sam)
	stays404("pentest, not on the campaign", sam, h.findingP)

	// A private program's hidden asset keeps its finding hidden.
	hidden := h.onB("new", sam)
	program := shared.NewID()
	h.exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, h.assetB.String())
	h.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility) VALUES ($1, $2, 'aw-p', repeat('a', 64), 'private')`,
		program.String(), h.tenant.String())
	h.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		h.tenant.String(), h.assetB.String(), program.String())
	stays404("hidden private-program asset", sam, hidden)
}
