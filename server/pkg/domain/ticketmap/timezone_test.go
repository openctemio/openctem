package ticketmap

import (
	"testing"
	"time"
)

// Dates sent to a tracker are the organization's calendar days.
func TestTicketDueDate_TenantTimezone(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		t.Fatal(err)
	}
	due := time.Date(2027, 1, 4, 20, 0, 0, 0, time.UTC)
	tpl, err := ParseTemplate(ObjectFinding, `{{ finding.sla_deadline }}|{{ finding.sla_deadline | date:"02/01/2006" }}`)
	if err != nil {
		t.Fatal(err)
	}
	v := Values{"finding.sla_deadline": Date(due)}
	if got := tpl.Render(v.In(loc)); got != "2027-01-05|05/01/2027" {
		t.Errorf("organization time zone: %q", got)
	}
	if got := tpl.Render(v.In(nil)); got != "2027-01-04|04/01/2027" {
		t.Errorf("no time zone set (UTC): %q", got)
	}
	if v["finding.sla_deadline"].Time.Location() != time.UTC {
		t.Error("In changed the original values")
	}
}
