package ticketmap

import "testing"

func TestDoneMeaning(t *testing.T) {
	cases := map[string]Intent{
		"Done":                IntentFixClaim,
		"Fixed":               IntentFixClaim,
		"Đã khắc phục":        IntentFixClaim,
		"False Positive":      IntentRequestFP,
		"Dương tính giả":      IntentRequestFP,
		"Risk Accepted":       IntentRequestAccept,
		"Won't Fix":           IntentRequestAccept,
		"Closed as duplicate": IntentSuggestDuplicate,
		"Closed":              "",
		"Cancelled":           "",
		"Rejected":            "",
	}
	for name, want := range cases {
		got, ok := DoneMeaning(name)
		if got != want || ok != (want != "") {
			t.Errorf("DoneMeaning(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
}

// doneWorkflow has one done status of each kind: fixed-like, false
// positive, accepted risk, a duplicate close and one with an unclear name.
func doneWorkflow() Workflow {
	return Workflow{
		Statuses: []WorkflowStatus{
			{ID: "1", Name: "New", Category: CategoryNew},
			{ID: "2", Name: "In fixing", Category: CategoryIndeterminate},
			{ID: "10", Name: "Fixed", Category: CategoryDone},
			{ID: "11", Name: "False Positive", Category: CategoryDone},
			{ID: "12", Name: "Risk Accepted", Category: CategoryDone},
			{ID: "13", Name: "Closed as duplicate", Category: CategoryDone},
			{ID: "14", Name: "Closed", Category: CategoryDone},
		},
	}
}

// A done status is not always a fix: each one is mapped by its id, to what
// its name means, and an unclear one is left for the admin.
func TestAutoMapStatus_DoneStatusesOneByOne(t *testing.T) {
	wf := doneWorkflow()
	m := AutoMapStatus(ObjectFinding, wf)
	intent := func(id string) (Intent, bool) {
		return m.IntentFor(StatusEvent{StatusID: id, Category: CategoryDone})
	}
	for id, want := range map[string]Intent{
		"10": IntentFixClaim,         // fixed-like name
		"11": IntentRequestFP,        // False Positive
		"12": IntentRequestAccept,    // Risk Accepted
		"13": IntentSuggestDuplicate, // duplicate close
	} {
		if got, ok := intent(id); !ok || got != want {
			t.Errorf("status %s: intent %q (mapped %v), want %q", id, got, ok, want)
		}
	}
	if got, ok := intent("14"); ok {
		t.Errorf("unclear done status \"Closed\" must stay unmapped, got %q", got)
	}
	for _, r := range m.Inbound {
		if r.Category == CategoryDone && r.StatusID == "" && r.Resolution == "" {
			t.Errorf("no rule may cover every done status: %+v", r)
		}
	}
	// Outbound: a fix never goes to False Positive or Risk Accepted, and
	// those states go to their own statuses.
	if got := m.Outbound[StateVerified].StatusID; got != "10" {
		t.Errorf("verified → %q, want 10 (Fixed)", got)
	}
	if got := m.Outbound[StateFalsePositive].StatusID; got != "11" {
		t.Errorf("false positive → %q, want 11", got)
	}
	if got := m.Outbound[StateAccepted].StatusID; got != "12" {
		t.Errorf("accepted → %q, want 12", got)
	}
	// The Check asks about the unclear one.
	issues := validateStatus(ObjectFinding, m, &ProjectMeta{Workflow: wf})
	found := false
	for _, i := range issues {
		if i.Code == "done_status_unmapped" && i.State == "14" {
			found = true
		}
	}
	if !found {
		t.Errorf("no done_status_unmapped for \"Closed\" in %v", issues)
	}
}

// A mapping saved with the old rule for every done status keeps working as
// saved (no silent change), and the Check names each done status that would
// count as a fix without meaning one.
func TestValidate_OldDoneCatchAllWarns(t *testing.T) {
	wf := doneWorkflow()
	m := StatusMap{Inbound: []InboundRule{{Category: CategoryDone, Intent: IntentFixClaim}}}
	if got, _ := m.IntentFor(StatusEvent{StatusID: "11", Category: CategoryDone}); got != IntentFixClaim {
		t.Fatalf("saved rule changed the outcome: %q", got)
	}
	warned := map[string]bool{}
	for _, i := range validateStatus(ObjectFinding, m, &ProjectMeta{Workflow: wf}) {
		if i.Code == "done_counts_as_fix" {
			warned[i.State] = true
		}
	}
	for _, id := range []string{"11", "12", "13", "14"} {
		if !warned[id] {
			t.Errorf("status %s: no done_counts_as_fix warning", id)
		}
	}
	if warned["10"] {
		t.Error("\"Fixed\" means a fix: no warning")
	}
}
