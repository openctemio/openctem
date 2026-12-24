package ticketmap

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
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
	tbl := TaskValues(task, ticketing.OutboundTaskText(task, []*vulnerability.Finding{f}), []*vulnerability.Finding{f}, 1, nil, "https://console.example.test")["task.findings_table"].Table
	if tbl == nil || len(tbl.Rows) != 1 {
		t.Fatalf("table = %+v", tbl)
	}
	if row := strings.Join(tbl.Rows[0], " | "); strings.Contains(row, "a@example.com") || !strings.Contains(row, "https://app.example.com/u:7") {
		t.Errorf("table row = %q", row)
	}
}

// What a finding exposes can also stand in its tags (a scanner writes them),
// in the name of its asset and in the asset's tags.
func TestValues_NoExposedValueInAnyAttribute(t *testing.T) {
	newFinding := func(risk vulnerability.DataExposureRisk) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "zap", vulnerability.SeverityMedium, "record of a@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.SetDataExposureRisk(risk); err != nil {
			t.Fatal(err)
		}
		f.SetTitle("record of a@example.com, 0901234567")
		f.SetDescription("a@example.com, 0901234567")
		f.SetLocation("https://app.example.com/u?mail=a@example.com&phone=0901234567", 7, 7, 0, 0)
		f.SetTags([]string{"pii", "phone:0901234567", "a@example.com"})
		return f
	}
	asset := &AssetInfo{Name: "https://app.example.com/u?mail=a@example.com&phone=0901234567", Type: "website", Tags: []string{"app:a@example.com", "env:prod"}}

	f := newFinding(vulnerability.DataExposureRiskHigh)
	v := FindingValues(f, asset, nil, "https://console.example.test")
	for path, val := range v {
		s := val.String()
		if strings.Contains(s, "0901234567") || strings.Contains(s, "a@example.com") || strings.Contains(s, "a example com") {
			t.Errorf("%s sends the exposed value: %q", path, s)
		}
	}
	if got := v["finding.asset_name"].String(); got != "https://app.example.com/u" {
		t.Errorf("finding.asset_name = %q: the place must stay", got)
	}
	if got := v["finding.display_title"].String(); got != "Data exposure finding on https://app.example.com/u" {
		t.Errorf("finding.display_title = %q", got)
	}
	if v["finding.environment"].IsEmpty() {
		t.Error("finding.environment is lost")
	}
	task := &remediation.Task{ID: shared.NewID(), TenantID: f.TenantID(), Title: "Close the export", CreatedAt: time.Now()}
	for path, val := range TaskValues(task, ticketing.OutboundTaskText(task, []*vulnerability.Finding{f}), []*vulnerability.Finding{f}, 1, nil, "https://console.example.test") {
		s := val.String()
		if val.Table != nil {
			for _, r := range val.Table.Rows {
				s += strings.Join(r, " ")
			}
		}
		if strings.Contains(s, "0901234567") || strings.Contains(s, "a@example.com") {
			t.Errorf("%s sends the exposed value: %q", path, s)
		}
	}

	// Any other finding keeps its tags and the name of its asset.
	full := FindingValues(newFinding(vulnerability.DataExposureRiskNone), asset, nil, "https://console.example.test")
	if full["finding.tags"].IsEmpty() || full["finding.asset_name"].String() != asset.Name {
		t.Errorf("an ordinary finding lost values: %q %q", full["finding.tags"].String(), full["finding.asset_name"].String())
	}
}
