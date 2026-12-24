package ticketmap

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Mapped fields and the findings table of a task follow the same location
// rule as the ticket text.
func TestValues_LocationCarriesNoRequestData(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "zap", vulnerability.SeverityMedium, "records")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	f.SetLocation("https://app.example.com/u?mail=a@example.com", 7, 7, 0, 0)

	v := FindingValues(f, nil, nil, "https://console.example.test")
	if got := v["finding.file_path"].String(); got != "https://app.example.com/u" {
		t.Errorf("finding.file_path = %q", got)
	}
	if got := v["finding.location"].String(); got != "https://app.example.com/u:7" {
		t.Errorf("finding.location = %q", got)
	}

	task := &remediation.Task{ID: shared.NewID(), TenantID: f.TenantID(), Title: "Close the export", CreatedAt: time.Now()}
	tbl := TaskValues(task, []*vulnerability.Finding{f}, 1, nil, "https://console.example.test")["task.findings_table"].Table
	if tbl == nil || len(tbl.Rows) != 1 {
		t.Fatalf("table = %+v", tbl)
	}
	if row := strings.Join(tbl.Rows[0], " | "); strings.Contains(row, "a@example.com") || !strings.Contains(row, "https://app.example.com/u:7") {
		t.Errorf("table row = %q", row)
	}
}
