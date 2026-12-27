package routes

// Files of manual, bug bounty and red team findings go through the attachment
// routes with the rights of the finding itself: reading needs findings:read
// and the finding in the caller's scope, changing needs findings:write.
// Pentest findings keep their campaign rules, and a scanner finding takes no
// files.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/integration"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/storage"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type attachmentHarness struct {
	*gsHarness
	files *integration.AttachmentService
}

func newAttachmentHarness(t *testing.T) *attachmentHarness {
	t.Helper()
	gs := newGroupScopeHarness(t)
	db := &postgres.DB{DB: gs.db}
	log := logger.NewNop()

	files := integration.NewAttachmentService(postgres.NewAttachmentRepository(db), storage.NewLocalStorage(t.TempDir()), log)
	pentestSvc := compliance.NewPentestService(postgres.NewPentestCampaignRepository(db),
		postgres.NewFindingRepository(db), nil, nil, nil, log)
	pentestSvc.SetCampaignMemberRepository(postgres.NewPentestCampaignMemberRepository(db))

	h := handler.NewAttachmentHandler(files, log)
	h.SetAccessChecker(pentestSvc)
	h.SetFindingFiles(gs.vuln)
	// The attachment routes on their own server, behind the harness's sign-in.
	router := infrahttp.NewChiRouter()
	registerAttachmentRoutes(router, h, Middleware(gs.dsAuth), nil)
	gs.srv.Close()
	gs.srv = httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(gs.srv.Close)

	t.Cleanup(func() {
		_, _ = gs.db.ExecContext(context.Background(), `DELETE FROM attachments WHERE tenant_id = $1`, gs.tenant.String())
	})
	return &attachmentHarness{gsHarness: gs, files: files}
}

// finding inserts a finding of one source on an asset.
func (h *attachmentHarness) finding(source string, asset shared.ID) shared.ID {
	h.t.Helper()
	id := shared.NewID()
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, $4, 'manual', 'attachment test', 'high', $1::text, 'confirmed')`,
		id.String(), h.tenant.String(), asset.String(), source)
	return id
}

func (h *attachmentHarness) send(user shared.ID, admin bool, perms []permission.Permission, method, path, contentType string, body io.Reader) (int, string) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, h.srv.URL+path, body)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("X-Test-User", user.String())
	if admin {
		req.Header.Set("X-Test-Admin", "1")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-Test-Perms", strings.Join(permission.ToStrings(perms), ","))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (h *attachmentHarness) upload(user shared.ID, admin bool, perms []permission.Permission, finding shared.ID) (int, string) {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if !finding.IsZero() {
		_ = mw.WriteField("context_type", "finding")
		_ = mw.WriteField("context_id", finding.String())
	}
	fw, err := mw.CreateFormFile("file", "proof.txt")
	if err != nil {
		h.t.Fatal(err)
	}
	_, _ = fw.Write([]byte("made-up proof for a test"))
	_ = mw.Close()
	status, body := h.send(user, admin, perms, http.MethodPost, "/api/v1/attachments", mw.FormDataContentType(), &buf)
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	if status == http.StatusCreated {
		return status, out.ID
	}
	return status, body
}

func (h *attachmentHarness) get(user shared.ID, admin bool, perms []permission.Permission, path string) (int, string) {
	h.t.Helper()
	return h.send(user, admin, perms, http.MethodGet, path, "", nil)
}

// getAs reads as a member of another organization, with every permission.
func (h *attachmentHarness) getAs(tenant, user shared.ID, path string) (int, string) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, h.srv.URL+path, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("X-Test-User", user.String())
	req.Header.Set("X-Test-Tenant", tenant.String())
	req.Header.Set("X-Test-Perms", strings.Join(permission.ToStrings(allRW), ","))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

var (
	findingRW = []permission.Permission{permission.FindingsRead, permission.FindingsWrite}
	findingRO = []permission.Permission{permission.FindingsRead}
	pentestRW = []permission.Permission{permission.PentestFindingsRead, permission.PentestFindingsWrite}
	allRW     = append(append([]permission.Permission{}, findingRW...), pentestRW...)
)

func listPath(finding shared.ID) string {
	return "/api/v1/attachments?context_type=finding&context_id=" + finding.String()
}

func TestAttachments_UploadSourcesFollowTheFinding(t *testing.T) {
	for _, source := range []string{"manual", "bug_bounty", "red_team"} {
		t.Run(source, func(t *testing.T) {
			h := newAttachmentHarness(t)
			mine, other := h.finding(source, h.assetA), h.finding(source, h.assetB)

			status, id := h.upload(h.memberA, false, findingRW, mine)
			if status != http.StatusCreated {
				t.Fatalf("upload by a member who may edit the finding = %d %.200s, want 201", status, id)
			}
			if st, body := h.get(h.memberA, false, findingRO, listPath(mine)); st != http.StatusOK || !strings.Contains(body, id) {
				t.Errorf("list by a reader = %d %.200s, want the file", st, body)
			}
			if st, body := h.get(h.memberA, false, findingRO, "/api/v1/attachments/"+id); st != http.StatusOK || !strings.Contains(body, "made-up proof") {
				t.Errorf("download by a reader = %d %.200s, want the bytes", st, body)
			}

			// Reading is not editing.
			if st, _ := h.upload(h.memberA, false, findingRO, mine); st != http.StatusForbidden {
				t.Errorf("upload without findings:write = %d, want 403", st)
			}
			if st, _ := h.send(h.memberA, false, findingRO, http.MethodDelete, "/api/v1/attachments/"+id, "", nil); st != http.StatusForbidden {
				t.Errorf("delete without findings:write = %d, want 403", st)
			}

			// Pentest permissions alone do not open a finding of another kind.
			if st, _ := h.get(h.memberA, false, pentestRW, "/api/v1/attachments/"+id); st != http.StatusNotFound {
				t.Errorf("download with pentest permissions only = %d, want 404", st)
			}
			if st, _ := h.upload(h.memberA, false, pentestRW, mine); st == http.StatusCreated {
				t.Error("upload with pentest permissions only succeeded")
			}

			// A finding outside the member's scope does not exist for them.
			st, otherID := h.upload(h.owner, true, nil, other)
			if st != http.StatusCreated {
				t.Fatalf("owner upload = %d %.200s, want 201", st, otherID)
			}
			for _, path := range []string{listPath(other), "/api/v1/attachments/" + otherID, "/api/v1/attachments/" + otherID + "/signed-url"} {
				if st, body := h.get(h.memberA, false, allRW, path); st != http.StatusNotFound {
					t.Errorf("out of scope GET %s = %d %.200s, want 404", path, st, body)
				}
			}
			if st, _ := h.upload(h.memberA, false, allRW, other); st != http.StatusNotFound {
				t.Errorf("out of scope upload = %d, want 404", st)
			}
			if st, _ := h.send(h.memberA, false, allRW, http.MethodDelete, "/api/v1/attachments/"+otherID, "", nil); st != http.StatusNotFound {
				t.Errorf("out of scope delete = %d, want 404", st)
			}
			// Nor can a file of one's own be linked onto it.
			st, orphan := h.upload(h.memberA, false, allRW, shared.ID{})
			if st != http.StatusCreated {
				t.Fatalf("orphan upload = %d %.200s", st, orphan)
			}
			link := `{"attachment_ids":["` + orphan + `"],"context_type":"finding","context_id":"` + other.String() + `"}`
			if st, _ := h.send(h.memberA, false, allRW, http.MethodPost, "/api/v1/attachments/link", "application/json", strings.NewReader(link)); st != http.StatusNotFound {
				t.Errorf("out of scope link = %d, want 404", st)
			}

			// A restricted member who does not see the finding, and someone of
			// another organization, see none of its files.
			for _, path := range []string{listPath(mine), "/api/v1/attachments/" + id, "/api/v1/attachments/" + id + "/signed-url"} {
				if st, body := h.get(h.memberStrict, false, allRW, path); st != http.StatusNotFound {
					t.Errorf("member without scope GET %s = %d %.200s, want 404", path, st, body)
				}
			}
			outsider := shared.NewID()
			for _, path := range []string{"/api/v1/attachments/" + id, "/api/v1/attachments/" + id + "/signed-url"} {
				if st, body := h.getAs(shared.NewID(), outsider, path); st != http.StatusNotFound {
					t.Errorf("another organization GET %s = %d %.200s, want 404", path, st, body)
				}
			}
			if st, body := h.getAs(shared.NewID(), outsider, listPath(mine)); strings.Contains(body, id) {
				t.Errorf("another organization list = %d %.200s, shows the file", st, body)
			}

			if st, body := h.send(h.memberA, false, findingRW, http.MethodDelete, "/api/v1/attachments/"+id, "", nil); st != http.StatusNoContent {
				t.Errorf("delete by an editor = %d %.200s, want 204", st, body)
			}
		})
	}
}

// What findings:read and findings:write open is only the files of the findings
// above: scanner findings, pentest findings and files with no finding are as
// before.
func TestAttachments_OtherContextsUnchanged(t *testing.T) {
	h := newAttachmentHarness(t)
	scanner := h.finding("sast", h.assetA)

	for name, target := range map[string]shared.ID{"scanner": scanner, "pentest": h.findingP} {
		if st, body := h.upload(h.memberA, false, allRW, target); st != http.StatusNotFound {
			t.Errorf("%s upload = %d %.200s, want 404", name, st, body)
		}
		if st, body := h.get(h.memberA, false, allRW, listPath(target)); st != http.StatusNotFound {
			t.Errorf("%s list = %d %.200s, want 404", name, st, body)
		}
	}
	if st, _ := h.upload(h.owner, true, nil, scanner); st != http.StatusNotFound {
		t.Errorf("owner upload to a scanner finding = %d, want 404", st)
	}
	if st, _ := h.upload(h.memberA, false, findingRW, shared.ID{}); st != http.StatusForbidden {
		t.Errorf("upload with no finding and no pentest permission = %d, want 403", st)
	}
	st, orphan := h.upload(h.memberA, false, pentestRW, shared.ID{})
	if st != http.StatusCreated {
		t.Fatalf("orphan upload = %d %.200s", st, orphan)
	}
	if st, _ := h.get(h.memberA, false, findingRO, "/api/v1/attachments/"+orphan); st != http.StatusNotFound {
		t.Errorf("own file with no finding, without pentest permission = %d, want 404", st)
	}
}

// Evidence notes are records of their own on the finding, not uploaded files.
func TestAttachments_ListLeavesEvidenceNotesOut(t *testing.T) {
	h := newAttachmentHarness(t)
	f := h.finding("manual", h.assetA)
	note := []byte(`{"description":"seen by hand"}`)
	if _, err := h.files.Upload(context.Background(), integration.UploadInput{
		TenantID: h.tenant.String(), Filename: "evidence-note-1.json", ContentType: "application/json",
		Size: int64(len(note)), Reader: bytes.NewReader(note), UploadedBy: h.memberA.String(),
		ContextType: "finding", ContextID: f.String(),
	}); err != nil {
		t.Fatal(err)
	}
	st, body := h.get(h.memberA, false, findingRO, listPath(f))
	if st != http.StatusOK || strings.Contains(body, "evidence-note-") {
		t.Errorf("list = %d %.200s, want 200 without the note", st, body)
	}
}
