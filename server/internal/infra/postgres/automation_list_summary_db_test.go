package postgres

import (
	"context"
	"encoding/json"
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

// A running automation executes its published version, so the list shows the
// kinds of that version, not of a draft that differs, and says the draft has
// unpublished changes. A draft equal to the published version shows as it is.
func TestAutomationList_SummaryFollowsPublishedVersion_DB(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	tenant := seedScanTriggerTenant(ctx, t, db)
	repo := NewAutomationRepository(&DB{DB: db})

	mk := func(name string) shared.ID {
		id := shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO automations (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), name); err != nil {
			t.Fatal(err)
		}
		return id
	}
	draftNode := func(wf shared.ID, key, typ, config string, order int) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `
			INSERT INTO automation_nodes (id, automation_id, node_key, node_type, name, description, ui_position_x, ui_position_y, config, created_at)
			VALUES ($1, $2, $3, $4, $3, '', 0, 0, $5::jsonb, now() + ($6 || ' seconds')::interval)`,
			shared.NewID().String(), wf.String(), key, typ, config, order); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(wf shared.ID, nodes []automation.DefinitionNode) {
		t.Helper()
		var cap int
		if err := db.QueryRowContext(ctx, `SELECT max_changes_per_run FROM automations WHERE id = $1`, wf.String()).Scan(&cap); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(automation.Definition{Nodes: nodes, Edges: []automation.DefinitionEdge{}, MaxChangesPerRun: cap})
		if err != nil {
			t.Fatal(err)
		}
		vid := shared.NewID()
		if _, err := db.ExecContext(ctx, `
			INSERT INTO automation_versions (id, tenant_id, automation_id, version, definition, digest, risk_class, status, published_at)
			VALUES ($1, $2, $3, 1, $4::jsonb, 'x', 'low', 'published', now())`, vid.String(), tenant.String(), wf.String(), string(raw)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE automations SET mode = 'live', published_version_id = $2 WHERE id = $1`, wf.String(), vid.String()); err != nil {
			t.Fatal(err)
		}
	}
	trigger := automation.DefinitionNode{NodeKey: "n1", NodeType: automation.NodeTypeTrigger, Name: "n1", Config: automation.NodeConfig{TriggerType: "manual"}}
	tags := automation.DefinitionNode{NodeKey: "n2", NodeType: automation.NodeTypeAction, Name: "n2", Config: automation.NodeConfig{ActionType: "add_tags"}}

	// The draft was changed after publishing: assign_user and a notification.
	changed := mk("live-changed")
	draftNode(changed, "n1", "trigger", `{"trigger_type":"manual"}`, 1)
	draftNode(changed, "n2", "action", `{"action_type":"assign_user"}`, 2)
	draftNode(changed, "n3", "notification", `{"notification_type":"slack"}`, 3)
	publish(changed, []automation.DefinitionNode{trigger, tags})

	// The draft is the published version.
	same := mk("live-same")
	draftNode(same, "n1", "trigger", `{"trigger_type":"manual"}`, 1)
	draftNode(same, "n2", "action", `{"action_type":"add_tags"}`, 2)
	publish(same, []automation.DefinitionNode{trigger, tags})

	// A simulate automation runs its draft: the draft is shown, no flag.
	sim := mk("simulate")
	draftNode(sim, "n1", "trigger", `{"trigger_type":"manual"}`, 1)
	draftNode(sim, "n2", "action", `{"action_type":"assign_user"}`, 2)

	res, err := repo.List(ctx, automation.WorkflowFilter{TenantID: &tenant}, pagination.Pagination{Page: 1, PerPage: 50})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	by := map[shared.ID]*automation.Workflow{}
	for _, w := range res.Data {
		by[w.ID] = w
	}
	c := by[changed].Summary
	if c == nil || !c.DraftChanged || c.TriggerType != "manual" || len(c.Steps) != 1 || c.Steps[0].Kind != "add_tags" {
		t.Fatalf("running automation with a changed draft = %+v, want the published steps (add_tags) and DraftChanged", c)
	}
	sm := by[same].Summary
	if sm == nil || sm.DraftChanged || len(sm.Steps) != 1 || sm.Steps[0].Kind != "add_tags" {
		t.Fatalf("running automation, draft equal = %+v", sm)
	}
	si := by[sim].Summary
	if si == nil || si.DraftChanged || len(si.Steps) != 1 || si.Steps[0].Kind != "assign_user" {
		t.Fatalf("simulate automation = %+v, want its draft", si)
	}
}

// A page of running automations costs three reads for the summaries (draft
// steps, draft links, published versions) however many rows it holds, never
// one per row.
func TestAutomationList_SummaryQueryCountIsPerPage_DB(t *testing.T) {
	ctx := context.Background()
	db, log := openCountedDB(t)
	tenant := seedScanTriggerTenant(ctx, t, db)
	repo := NewAutomationRepository(&DB{DB: db})

	raw, err := json.Marshal(automation.Definition{
		Nodes: []automation.DefinitionNode{{NodeKey: "n1", NodeType: automation.NodeTypeTrigger, Name: "n1", Config: automation.NodeConfig{TriggerType: "manual"}}},
		Edges: []automation.DefinitionEdge{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		id, vid := shared.NewID(), shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO automations (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), "running-"+id.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO automation_nodes (id, automation_id, node_key, node_type, name, description, ui_position_x, ui_position_y, config)
			VALUES ($1, $2, 'n1', 'trigger', 'n1', '', 0, 0, '{"trigger_type":"manual"}'::jsonb)`, shared.NewID().String(), id.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO automation_versions (id, tenant_id, automation_id, version, definition, digest, risk_class, status, published_at)
			VALUES ($1, $2, $3, 1, $4::jsonb, 'x', 'low', 'published', now())`, vid.String(), tenant.String(), id.String(), string(raw)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE automations SET mode = 'live', published_version_id = $2 WHERE id = $1`, id.String(), vid.String()); err != nil {
			t.Fatal(err)
		}
	}

	log.reset()
	res, err := repo.List(ctx, automation.WorkflowFilter{TenantID: &tenant}, pagination.Pagination{Page: 1, PerPage: 50})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(res.Data) != 6 {
		t.Fatalf("listed %d automations, want 6", len(res.Data))
	}
	for _, w := range res.Data {
		if w.Summary == nil {
			t.Fatalf("no summary for %s", w.ID)
		}
	}
	nodes := log.count("FROM automation_nodes")
	edges := log.count("FROM automation_edges")
	versions := log.count("FROM automation_versions")
	if nodes != 1 || edges != 1 || versions != 1 {
		t.Fatalf("summary reads for a page of 6 running automations: nodes=%d edges=%d versions=%d, want 1 each (3 in all)", nodes, edges, versions)
	}
}
