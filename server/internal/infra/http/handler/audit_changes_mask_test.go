package handler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// recordedAudit keeps the rows it is given.
type recordedAudit struct {
	fakeAuditRepo
	rows []*auditdom.AuditLog
}

func (r *recordedAudit) Create(_ context.Context, l *auditdom.AuditLog) error {
	r.rows = append(r.rows, l)
	return nil
}

// A row from before the rule may hold a secret: the list, the export as CSV
// and as JSON lines hide it. A new row does not get it in the first place.
func TestAuditChanges_SecretsAreHiddenWhenReadAndWhenRecorded(t *testing.T) {
	secret := "Xq7Rm2" + "Lp9Vt4"
	c := auditdom.NewChanges().
		Set("config", map[string]any{"accessKey": secret}, map[string]any{"accessKey": secret + "2"}).
		SetAfter("url", "https://hooks.slack.com/services/T0/B0/"+secret).
		Set("role", "viewer", "member")
	old, err := auditdom.NewAuditLog(auditdom.ActionIntegrationUpdated, auditdom.ResourceTypeIntegration, "i1", auditdom.ResultSuccess)
	if err != nil {
		t.Fatal(err)
	}
	old.WithChanges(c)
	list, _ := json.Marshal(toAuditLogResponse(old))
	line, _ := json.Marshal(auditExportColumns(old))
	for name, out := range map[string]string{"list": string(list), "JSON lines": string(line), "CSV": strings.Join(auditExportCSVRow(old), ",")} {
		if strings.Contains(out, secret) {
			t.Errorf("%s shows the secret: %s", name, out)
		}
		if !strings.Contains(out, "viewer") || !strings.Contains(out, "member") {
			t.Errorf("%s lost what is not secret: %s", name, out)
		}
	}

	repo := &recordedAudit{}
	svc := auditsvc.NewAuditService(repo, logger.NewNop())
	ev := auditsvc.NewSuccessEvent(auditdom.ActionIntegrationUpdated, auditdom.ResourceTypeIntegration, "i1").WithChanges(c)
	if err := svc.LogEvent(context.Background(), auditsvc.AuditContext{TenantID: shared.NewID().String()}, ev); err != nil {
		t.Fatal(err)
	}
	if len(repo.rows) != 1 {
		t.Fatalf("%d rows, want 1", len(repo.rows))
	}
	if raw, _ := json.Marshal(repo.rows[0].Changes()); strings.Contains(string(raw), secret) {
		t.Errorf("recorded the secret: %s", raw)
	}
}

// Every answer that carries the changes of an audit row takes them through the
// rule, whoever wrote the row.
func TestAuditChanges_OnlyLeaveThroughTheRule(t *testing.T) {
	files, err := filepath.Glob("audit*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no files: %v", err)
	}
	reads := regexp.MustCompile(`(\S*)\b\w+\.Changes\(\)`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reads.FindAllStringSubmatch(string(src), -1) {
			found++
			if m[1] != "auditsvc.MaskChanges(" {
				t.Errorf("%s: %s does not go through auditsvc.MaskChanges", f, m[0])
			}
		}
	}
	if found < 2 {
		t.Errorf("found %d reads, want the list and the export", found)
	}
}
