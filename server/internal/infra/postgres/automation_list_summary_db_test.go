package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The automation list shows each automation's trigger and steps by kind, from
// one extra read for the page, inside the caller's organization, in builder
// order and without configuration values. Against real Postgres.
func TestAutomationList_SummaryByKind_TwoOrganizations_DB(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	mine := seedScanTriggerTenant(ctx, t, db)
	theirs := seedScanTriggerTenant(ctx, t, db)
	repo := NewAutomationRepository(&DB{DB: db})

	mk := func(tenant shared.ID, name string) shared.ID {
		id := shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO automations (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), name); err != nil {
			t.Fatal(err)
		}
		return id
	}
	node := func(wf shared.ID, key, typ, config string, order int) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `
			INSERT INTO automation_nodes (id, automation_id, node_key, node_type, name, description, ui_position_x, ui_position_y, config, created_at)
			VALUES ($1, $2, $3, $4, $3, '', 0, 0, $5::jsonb, now() + ($6 || ' seconds')::interval)`,
			shared.NewID().String(), wf.String(), key, typ, config, order); err != nil {
			t.Fatal(err)
		}
	}
	secretHost := "10.9.8.7.internal-secret.example"
	wf := mk(mine, "summary-mine")
	// Inserted out of builder order on purpose: order is by creation time.
	node(wf, "n3", "notification", `{"notification_type":"slack","notification_config":{"integration_id":"`+secretHost+`"}}`, 3)
	node(wf, "n1", "trigger", `{"trigger_type":"finding_created"}`, 1)
	node(wf, "n2", "action", `{"action_type":"assign_user","action_config":{"user_id":"`+secretHost+`"}}`, 2)
	node(wf, "n4", "condition", `{"condition_expr":"severity == '`+secretHost+`'"}`, 4)
	empty := mk(mine, "summary-empty")

	// Another organization's automation with its own nodes.
	other := mk(theirs, "summary-theirs")
	node(other, "t1", "trigger", `{"trigger_type":"manual"}`, 1)
	node(other, "a1", "action", `{"action_type":"create_ticket"}`, 2)

	res, err := repo.List(ctx, automation.WorkflowFilter{TenantID: &mine}, pagination.Pagination{Page: 1, PerPage: 50})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var got, emptyW *automation.Workflow
	for _, w := range res.Data {
		if w.TenantID != mine {
			t.Fatalf("list of my organization holds %s of another", w.Name)
		}
		switch w.ID {
		case wf:
			got = w
		case empty:
			emptyW = w
		case other:
			t.Fatal("another organization's automation is listed")
		}
	}
	if got == nil || got.Summary == nil {
		t.Fatalf("no summary for %s", wf)
	}
	if got.Summary.TriggerType != "finding_created" {
		t.Fatalf("trigger = %q", got.Summary.TriggerType)
	}
	want := []automation.StepKind{{NodeType: "action", Kind: "assign_user"}, {NodeType: "notification", Kind: "slack"}, {NodeType: "condition"}}
	if len(got.Summary.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %+v", got.Summary.Steps, want)
	}
	for i := range want {
		if got.Summary.Steps[i] != want[i] {
			t.Fatalf("step %d = %+v, want %+v (builder order)", i, got.Summary.Steps[i], want[i])
		}
	}
	// Kinds only: nothing of the configuration is in the summary.
	if s := strings.Join([]string{got.Summary.TriggerType, got.Summary.Steps[0].Kind, got.Summary.Steps[1].Kind, got.Summary.Steps[2].Kind}, " "); strings.Contains(s, secretHost) {
		t.Fatalf("summary carries a configuration value: %s", s)
	}
	if emptyW == nil || emptyW.Summary == nil || emptyW.Summary.TriggerType != "" || len(emptyW.Summary.Steps) != 0 {
		t.Fatalf("an automation without nodes has an empty summary, got %+v", emptyW)
	}

	// The other organization sees only its own.
	res2, err := repo.List(ctx, automation.WorkflowFilter{TenantID: &theirs}, pagination.Pagination{Page: 1, PerPage: 50})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(res2.Data) != 1 || res2.Data[0].ID != other || res2.Data[0].Summary.TriggerType != "manual" ||
		len(res2.Data[0].Summary.Steps) != 1 || res2.Data[0].Summary.Steps[0].Kind != "create_ticket" {
		t.Fatalf("other organization's list = %+v", res2.Data)
	}
}
