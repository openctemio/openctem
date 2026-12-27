package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// uploadWithKey is upload sent with an API key instead of a session.
func (ih *importHarness) uploadWithKey(t *testing.T, name string, data []byte) handler.FindingImportResponse {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	w, _ := mw.CreateFormFile("file", name)
	_, _ = w.Write(data)
	_ = mw.Close()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/imports", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Idempotency-Key", shared.NewID().String())
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, ih.tenantID)
	ctx = context.WithValue(ctx, middleware.UserIDKey, ih.userID)
	ctx = context.WithValue(ctx, middleware.APIKeyIDKey, shared.NewID().String())
	ctx = context.WithValue(ctx, middleware.APIKeyNameKey, "nightly import")
	rec := httptest.NewRecorder()
	ih.h.Import(rec, req.WithContext(ctx))
	var resp handler.FindingImportResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("import %d: %s", rec.Code, rec.Body)
	}
	return ih.finish(t, rec, resp)
}

// refusedRow is a rule sarifWithRules puts on a line findings.start_line cannot
// hold, so the database refuses that finding.
const refusedRow = "refused"

func sarifWithRules(rules ...string) []byte {
	results := make([]string, 0, len(rules))
	for i, r := range rules {
		line := i + 1
		if r == refusedRow {
			line = 3_000_000_000
		}
		results = append(results, fmt.Sprintf(`{"ruleId":%q,"level":"error","message":{"text":"finding %s"},
			"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.go"},"region":{"startLine":%d}}}]}`, r, r, line))
	}
	return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint-example"}},
		"versionControlProvenance":[{"repositoryUri":"https://git.example.com/team/app","branch":"main"}],
		"results":[` + strings.Join(results, ",") + `]}]}`)
}

// An upload sent with an API key stores its findings, through the worker: new
// ones, the same file again as sightings of them, and the good rows of a file
// with one the database refuses. The receipt says what is stored, and what the
// uploads write on a timeline names the key.
func TestFindingImport_WithAnAPIKeyStoresTheFindings_DB(t *testing.T) {
	ih := newImportHarness(t, ingest.SourceResolveDryRun)
	for _, step := range []struct {
		name                             string
		rules                            []string
		created, updated, failed, stored int
	}{
		{"new findings", []string{"R1", "R2"}, 2, 0, 0, 2},
		{"the same file again", []string{"R1", "R2"}, 0, 2, 0, 2},
		{"one bad row", []string{"R3", refusedRow, "R4"}, 2, 0, 1, 4},
	} {
		resp := ih.uploadWithKey(t, "report.sarif", sarifWithRules(step.rules...))
		if len(resp.Files) != 1 || resp.Files[0].Error != nil || resp.Receipt == nil {
			t.Fatalf("%s: %+v", step.name, resp)
		}
		if c := resp.Receipt.Counts; c.Created != step.created || c.Updated != step.updated || c.Failed != step.failed {
			t.Errorf("%s: the receipt says %+v, want %d created, %d updated, %d failed", step.name, c, step.created, step.updated, step.failed)
		}
		if n := ih.count(t, `SELECT count(*) FROM findings WHERE tenant_id = $1`, ih.tenantID); n != step.stored {
			t.Errorf("%s: %d findings stored, want %d", step.name, n, step.stored)
		}
	}
	if n := ih.count(t, `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND via_id IS NULL`, ih.tenantID); n != 0 {
		t.Errorf("%d timeline rows of the key's uploads do not name it", n)
	}
}
